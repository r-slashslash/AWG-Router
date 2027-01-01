"""Где живёт сервер AWG и как до него дотянуться.

Два вида «цели»:
  * container — контейнер AmneziaVPN (amnezia-awg2 / amnezia-awg), конфиг в /opt/amnezia/awg;
  * host      — AmneziaWG прямо на хосте под systemd (awg-quick@awg0), конфиг в
                /etc/amnezia/amneziawg. Панель может установить такой сервер сама.

Панель запущена с pid: host и privileged, поэтому видит файлы цели через
/proc/<pid>/root и входит в её пространства имён через nsenter.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import glob
import hashlib
import http.client
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
import urllib.parse

from . import awgserver, config, nftgen, routernet
from .i18n import Msg, MsgError, msg_of

log = logging.getLogger("awgr.system")

HOST_BIN_DIR = "/usr/local/bin"
# wg и wg-quick сервера WireGuard на хосте (1.27.0) — в своей папке панели, а не в HOST_BIN_DIR: там они заменяли WireGuard,
# который владелец сервера сам положил в /usr/local/bin, вставали в PATH раньше программ дистрибутива и уходили с панелью
# (проверка Ц, Ц2-03). Служба зовёт их по полному пути и с этой папкой первой в PATH (wg-quick зовёт wg по имени); откат и
# удаление убирают папку целиком (WG_BIN_ROOT; install.sh — WG_BIN)
WG_BIN_ROOT = "/usr/local/lib/awg-router"
WG_BIN_DIR = f"{WG_BIN_ROOT}/bin"
HOST_UNIT = "/etc/systemd/system/awg-quick@.service"
# Правила панели «до её запуска» (engine.HOLD_FILE): после перезагрузки хоста таблицы панели нет, и пока
# панель не запустилась, клиенты шли бы мимо выходов напрямую. Служба ставит их перед подъёмом сервера —
# только если таблицы ещё нет (при перезапуске службы действуют настоящие правила панели). Не встали — сервер не запускается
# (Я1б.04; до 1.27.0 ошибка запуску не мешала, и до панели все, и с «Блокировать», шли напрямую): панель, придя, ставит свои
# правила и поднимает его сама (Engine._watch_server). Файла нет — нет и панели, или выбрано «Вернуть всё напрямую»: запускается.
HOLD_NAME = "awgr-hold-{iface}.nft"
# «Правила панели на хосте стоят» — её слово для службы (Engine._rules_note): nft хоста может не быть вовсе или не работать, и
# спросить его о таблице нельзя, а панель ставит правила своим. Работает и таблицы не видит — отметка устарела (`nft flush ruleset`
# при остановленной панели): ей не верить. /run после перезагрузки пуст, как и таблицы ядра
RULES_MARK = "/run/awgr-rules"
# IPv6 клиентов «до панели» (1.25.0, П11) — отдельным файлом и отдельной командой: на ядре с ipv6.disable=1 таблица ip6
# не встанет, а в одном файле с правилами IPv4 её отказ уронил бы и их
HOLD6_NAME = "awgr-hold6-{iface}.nft"
UNIT_TEXT = f"""[Unit]
Description=AmneziaWG via awg-quick for %I (AWG Router)
After=network-online.target nss-lookup.target
Wants=network-online.target nss-lookup.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/bin/sh -c 'f={config.HOST_AWG_DIR}/{HOLD_NAME.format(iface="%i")}; [ -f "$$f" ] || exit 0; if command -v nft >/dev/null 2>&1; then nft list table ip {config.NFT_TABLE} >/dev/null 2>&1 && exit 0; nft -f "$$f" && exit 0; t=$$(nft list tables 2>/dev/null) && {{ echo "$$t" | grep -qx "table ip {config.NFT_TABLE}" && exit 0; no=1; }}; fi; [ -z "$$no" ] && [ -f {RULES_MARK} ] && exit 0; echo "AWG Router: no rules of the panel - the AmneziaWG server waits for the panel" >&2; exit 1'
ExecStartPre=-/bin/sh -c 'f={config.HOST_AWG_DIR}/{HOLD6_NAME.format(iface="%i")}; [ -f "$$f" ] && command -v nft >/dev/null && nft -f "$$f"; exit 0'
ExecStart=/usr/local/bin/awg-quick up %i
ExecStop=/usr/local/bin/awg-quick down %i
ExecReload=/bin/bash -c 'exec /usr/local/bin/awg syncconf %i <(exec /usr/local/bin/awg-quick strip %i)'
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=infinity

[Install]
WantedBy=multi-user.target
"""


class SysError(MsgError, RuntimeError):
    """Ошибка с сообщением для интерфейса (Msg) или технической строкой. docker — код отказа Docker (docker_api), 0 — не от него."""

    def __init__(self, msg, docker: int = 0):
        self.docker = docker
        if isinstance(msg, Msg):
            super().__init__(msg)
        else:
            RuntimeError.__init__(self, msg)
            self.msg = str(msg)


# ======================================================================= docker
class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: int = 10):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        """Файл сокета мёртв или пропал (config.DOCKER_SOCK_MOUNT: Docker пересоздал его на хосте, Ч6.10) — тот же сокет хоста
        через корень PID 1; до 1.27.0 панель до своего перезапуска не видела Docker вовсе."""
        paths = [self._path] + ([config.DOCKER_SOCK_HOST] if self._path == config.DOCKER_SOCK_MOUNT else [])
        first = None
        for path in paths:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(self.timeout)
                s.connect(path)
            except OSError as e:
                s.close()               # Docker нет или он перезапускается: сокет не оставлять сборщику мусора
                first = first or e
                if path != self._path or isinstance(e, (ConnectionRefusedError, FileNotFoundError)):
                    continue
                break                   # не ответил за срок — не «мёртвый файл»: второй раз столько же не ждать
            self.sock = s
            return
        raise first


_DOCKER_ID = re.compile(r"\b[0-9a-f]{64}\b")


def _docker_error(method: str, path: str, status: int, body: bytes) -> str:
    """Отказ Docker — причина (поле message ответа), без номеров из 64 знаков: Docker вставляет в текст новый номер на каждую
    попытку («… on endpoint awg-router-wg (3f0c…): Bind for 0.0.0.0:6184 failed: port is already allocated»). «Сказать один раз
    на причину» сравнивает тексты и видел каждый раз другую: до 360 одинаковых сообщений в час, а сама причина обрезалась раньше
    слов о порте (Ч6.17)."""
    try:
        why = json.loads(body)["message"]
    except (ValueError, KeyError, TypeError):
        why = body.decode("utf-8", "replace")
    return _DOCKER_ID.sub("…", f"Docker API {method} {path}: HTTP {status} {str(why).strip()}")[:500]


def docker_api(method: str, path: str, timeout: int = 10, body: dict | bytes | None = None):
    """Запрос к Docker. body: dict — JSON, bytes — архив tar (PUT …/archive). Любой запуск контейнера — сперва с проверкой его сети
    (_net_back)."""
    if method == "POST" and path.endswith("/start"):
        _net_back(path[:-len("/start")])
    conn = _UnixHTTP(config.DOCKER_SOCK, timeout)
    try:
        if body is None:
            conn.request(method, path)
        elif isinstance(body, bytes):
            conn.request(method, path, body, {"Content-Type": "application/x-tar"})
        else:
            conn.request(method, path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        r = conn.getresponse()
        body = r.read()
        if r.status == 404:
            return None
        if r.status >= 300:
            raise SysError(_docker_error(method, path, r.status, body), docker=r.status)
        return json.loads(body) if body.strip() else {}
    finally:
        conn.close()


def docker_get(path: str):
    return docker_api("GET", path)


def _net_back(path: str) -> None:
    """Перед запуском контейнера с опубликованным портом: подключён ли он к своей основной сети. Docker 29.0–29.4 (он же — пакет
    docker.io в Ubuntu), не получив порта (занят другой программой), отрывает от неё контейнер, и следующий запуск проходит — без сети
    и без порта: «работает», а подключиться нельзя, и сам Docker этого не исправляет никогда (тестовый VPS, этап 3.2, часть 4; опыт
    на шести версиях). Не вышло — запуск идёт как есть."""
    try:
        info = docker_get(path + "/json") or {}
        hc = info.get("HostConfig") or {}
        net = hc.get("NetworkMode") or "default"
        net = "bridge" if net == "default" else net
        have = (info.get("NetworkSettings") or {}).get("Networks")
        if (info.get("State") or {}).get("Running") or not hc.get("PortBindings") or not isinstance(have, dict) or net in have \
                or net in ("host", "none") or net.startswith("container:"):
            return
        docker_api("POST", f"/networks/{urllib.parse.quote(net)}/connect", body={"Container": info["Id"]})
        log.warning("container %s had lost its network %s after a refused start: connected again", (info.get("Name") or path).lstrip("/"), net)
    except (SysError, OSError, http.client.HTTPException, ValueError, KeyError) as e:
        log.info("%s: is its network in place: %s", path, e)


def docker_events(fn) -> None:
    """Поток событий запуска контейнеров (GET /events): fn(имя контейнера) на каждое. Возвращается, когда
    Docker закрыл соединение (перезапуск Docker); ждёт без предела времени — вызывать в своём потоке."""
    flt = urllib.parse.quote(json.dumps({"type": ["container"], "event": ["start", "restart"]}))
    conn = _UnixHTTP(config.DOCKER_SOCK, None)
    try:
        conn.request("GET", f"/events?filters={flt}")
        r = conn.getresponse()
        if r.status != 200:
            raise SysError(f"Docker API /events: HTTP {r.status}")
        while True:
            line = r.readline(65536)
            if not line:
                return
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            name = ((ev.get("Actor") or {}).get("Attributes") or {}).get("name")
            if isinstance(name, str):
                fn(name)
    finally:
        conn.close()


def docker_nets() -> tuple[list[str], list[str]]:
    """Сети Docker этого сервера (IPv4) и адреса AmneziaDNS (контейнеры приложения AmneziaVPN «amnezia-dns…»: его DNS
    приложение вписывает своим клиентам) — клиентам VPN закрыто первое, кроме второго (Л1.08). → (сети, адреса)."""
    nets, dns = set(), set()
    for n in docker_get("/networks") or []:
        for c in ((n.get("IPAM") or {}).get("Config") or []):
            try:
                net = ipaddress.ip_network(str(c.get("Subnet") or ""), strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen:
                nets.add(str(net))
    # и остановленные (all=1): AmneziaDNS, который не работал, пока панель читала список (перезагрузка, перезапуск), иначе
    # до следующего чтения оставался закрыт — у клиентов приложения не было имён (Т8); адрес у приложения постоянный
    for c in docker_get("/containers/json?all=1") or []:
        if any(str(n).lstrip("/").startswith("amnezia-dns") for n in c.get("Names") or ()):
            for nw in ((c.get("NetworkSettings") or {}).get("Networks") or {}).values():
                try:
                    dns.add(str(ipaddress.IPv4Address((nw.get("IPAMConfig") or {}).get("IPv4Address")
                                                      or nw.get("IPAddress") or "")))
                except ValueError:
                    pass
    return sorted(nets), sorted(dns)


def docker_containers() -> list[str]:
    try:
        cs = docker_get("/containers/json") or []
    except OSError:
        return []
    return [n.lstrip("/") for c in cs for n in c.get("Names", [])]


def cmd_label(cmd: list[str]) -> str:
    """Команда для текста ошибки, как её понял бы человек: без обёртки `nsenter … --` и без путей
    (это временные файлы панели в её контейнере — на хосте их нет, искать там нечего)."""
    if cmd and cmd[0] == "nsenter" and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1:]
    return " ".join(a for a in cmd[:6] if not a.startswith("/"))


def read_text(path: str) -> str:
    """Файл сервера с диска панели. Правят его и руками: подпись в чужой кодировке («# Вася» из старого «Блокнота») awg пропускает, а строгое
    чтение роняло весь список клиентов — на хосте после обновления они шли мимо «Блокировать» и своих выходов, в режиме контейнера VPN не
    было ни у кого (Я6а.12, Я8б.16). Ключи, адреса и порты — латиница: знак-замена бывает только в подписи и в имени."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def run(cmd: list[str], *, input: str | None = None, timeout: int = 30,
        check: bool = True) -> subprocess.CompletedProcess:
    # чужое в ответе бывает в любой кодировке (комментарий правила iptables из старого «Блокнота»): со строгим чтением порт SOCKS5 не
    # открывался никому, а обратный выход за ufw молчал (Я13а.01)
    p = subprocess.run(cmd, input=input, capture_output=True, text=True, errors="replace", timeout=timeout)
    if check and p.returncode != 0:
        raise SysError(f"{cmd_label(cmd)}: {(p.stderr or p.stdout).strip()[:400]}")
    return p


def _parse_dump(text: str) -> dict:
    peers = {}
    lines = text.strip().split("\n")
    for line in lines[1:]:
        f = line.split("\t")
        if len(f) < 8:
            continue
        pk, _psk, endpoint, allowed, hs, rx, tx = f[:7]
        peers[pk] = {
            "endpoint": None if endpoint == "(none)" else endpoint,
            "allowed_ips": allowed,
            "handshake": int(hs or 0),
            "rx": int(rx or 0),
            "tx": int(tx or 0),
        }
    return peers


def parse_all_dump(text: str) -> dict[str, dict]:
    """`awg show all dump` → {интерфейс: пиры, как у _parse_dump}. Первое поле каждой строки — имя
    интерфейса; первая строка интерфейса — его собственная (у AmneziaWG в ней ещё и Jc, S1–S4, H1–H4…,
    поэтому строки различаются по порядку, а не по числу полей), дальше — его пиры."""
    out: dict[str, dict] = {}
    for line in text.strip().split("\n"):
        f = line.split("\t")
        if len(f) < 2:
            continue
        if f[0] not in out:                 # первая строка интерфейса — его ключи и порт
            out[f[0]] = {}
            continue
        if len(f) < 9:
            continue
        _, pk, _psk, endpoint, allowed, hs, rx, tx = f[:8]
        try:
            out[f[0]][pk] = {"endpoint": None if endpoint == "(none)" else endpoint, "allowed_ips": allowed,
                             "handshake": int(hs or 0), "rx": int(rx or 0), "tx": int(tx or 0)}
        except ValueError:
            continue
    return out


def local_awg(args: list[str], input: str | None = None) -> str:
    """Утилита awg самой панели (для genkey/pubkey/genpsk)."""
    return run(["awg"] + args, input=input, timeout=10).stdout.strip()


def genkey() -> tuple[str, str]:
    priv = local_awg(["genkey"])
    return priv, local_awg(["pubkey"], input=priv + "\n")


def pubkey(priv: str) -> str:
    return local_awg(["pubkey"], input=priv + "\n")


# ======================================================================= цели
class Target:
    kind = "?"
    proto = "awg"           # сервер какого протокола (WgTarget — "wg", этап 2.2)

    def __init__(self, name: str, pid: int, iface: str, conf_path: str, started: str):
        self.name = name
        self.pid = pid
        self.iface = iface
        self.conf_path = conf_path   # путь внутри файловой системы цели
        self.started = started
        self.exists = True

    # совместимость со старым кодом/интерфейсом
    @property
    def container(self) -> str:
        return self.name

    @property
    def server(self) -> "Target":
        """Сервер AmneziaWG этой цели. Цель — «сеть маршрутизации»: в ней правила, выходы, DNS, очереди, учёт. На хосте и в
        демо это одно и то же; в режиме контейнера (1.27.0) — маршрутизатор, а сервер — его вход (RouterTarget.server).
        Выключен выключателем (этап 2.3, часть 1б) — его файлы (AwgOff): на хосте сеть правил остаётся, а сервера нет."""
        return getattr(self, "awg_off_srv", None) or self

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}:{self.pid}:{self.started}"

    @property
    def dir(self) -> str:
        return os.path.dirname(self.conf_path)

    @property
    def clients_table_path(self) -> str:
        return f"{self.dir}/clientsTable"

    def host_path(self, p: str) -> str:
        return f"/proc/{self.pid}/root{p}"

    def gone(self) -> bool:
        """Процесса цели уже нет (контейнер упал или перезапускается): его файлы не прочитать, и «не прочитался» тогда
        не значит «файла нет»."""
        return not os.path.isdir(self.host_path("/"))

    # наши бинарники в сети цели
    def ns(self, cmd: list[str], **kw) -> subprocess.CompletedProcess:
        return run(["nsenter", "-t", str(self.pid), "-n", "--"] + cmd, **kw)

    # бинарники и сокеты самой цели
    def native(self, cmd: list[str], **kw) -> subprocess.CompletedProcess:
        raise NotImplementedError


    def read_file(self, p: str) -> str | None:
        try:
            return read_text(self.host_path(p))
        except OSError:
            return None

    def write_file(self, p: str, text: str, mode: int = 0o600) -> None:
        self.write_files([(p, text, mode)])

    def write_files(self, files: list[tuple[str, str, int]]) -> None:
        """Файлы [(путь, текст, права)] — все или ни одного (решения Ч, Ч3б.02): сначала временные рядом, потом
        переименования — им места на диске не нужно. Раньше на почти полном диске конфиг записывался, а имена нет: панель
        отвечала ошибкой, клиента в списке уже не было, а сервер его пускал. Не вышло — временные прочь: в них ключи и
        пароли, и занятое ими место не даёт вернуть прежний файл."""
        tmps = []
        try:
            for p, text, mode in files:
                hp = self.host_path(p)
                os.makedirs(os.path.dirname(hp), exist_ok=True)
                tmp = f"{hp}.awgr-{os.getpid()}"
                tmps.append((tmp, hp))
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())    # конфиг сервера с клиентами: после сбоя питания не должен оказаться пустым
            for tmp, hp in tmps:
                os.replace(tmp, hp)
        except BaseException:
            for tmp, _ in tmps:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
            raise

    def keep_copy(self, p: str) -> str:
        """Копия файла рядом, байт в байт (подписи в нём бывают в любой кодировке) и только для root (в нём ключи). → её путь."""
        to = f"{p}.before-{time.strftime('%Y%m%d-%H%M%S')}"
        with open(self.host_path(p), "rb") as f:
            data = f.read()
        with os.fdopen(os.open(self.host_path(to), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return to

    # ------------------------------------------------------------- сервер
    @property
    def awg_bin(self) -> str:
        return "awg"

    def dump(self) -> dict:
        errors = []
        for b in dict.fromkeys([self.awg_bin, "awg", "wg"]):
            try:
                return _parse_dump(self.native([b, "show", self.iface, "dump"], timeout=10).stdout)
            except Exception as e:  # noqa: BLE001
                errors.append(str(e))
        raise SysError("awg show: " + " | ".join(errors)[:300])

    def sync(self, sc: awgserver.ServerConf) -> None:
        """Применить пиры и параметры без перезапуска интерфейса."""
        tmp = self.sync_tmp
        self.write_file(tmp, sc.stripped())
        try:
            self.native([self.awg_bin, "syncconf", self.iface, tmp], timeout=20)
        finally:
            try:
                os.remove(self.host_path(tmp))
            except OSError:
                pass

    sync_tmp = "/tmp/awgr-sync.conf"

    def is_up(self) -> bool:
        """Есть ли интерфейс сервера в его сети (контейнер мог остаться без awg0, если упал amneziawg-go)."""
        return self.ns(["ip", "link", "show", self.iface], check=False).returncode == 0

    def _iface_now(self) -> bool:
        return self.is_up()

    def stays_up(self, secs: float = None, hold: float = None) -> bool:
        """После перезапуска: интерфейс сервера поднялся и не пропал через hold секунд — значения, которых AmneziaWG
        не принимает, валят его сразу или сразу после подъёма (S4 = 65535, Л4.08). Та же проверка — у включения выключенного
        с новыми настройками (_holds, этап 2.3, часть 1г)."""
        return _holds(self._iface_now, secs, hold)

    def restart(self) -> None:
        raise NotImplementedError

    def change_port(self, old_port: int, new_port: int, old_conf: str | None) -> None:
        """Запустить сервер на новом порту (ListenPort в конфиге уже новый). На хосте хватает перезапуска."""
        self.restart()

    def stop(self) -> None:
        """Остановить сервер (интерфейс убран) — между stop и start выгружается модуль ядра."""
        raise NotImplementedError

    def start(self) -> None:
        raise NotImplementedError

    def psk_for_new_client(self) -> str:
        return local_awg(["genpsk"])


class ContainerTarget(Target):
    kind = "container"

    def native(self, cmd, **kw):
        return run(["nsenter", "-t", str(self.pid), "-m", "-n", "--"] + cmd, **kw)


    @property
    def awg_bin(self) -> str:
        return "wg" if self.iface == "wg0" else "awg"

    _own: bool | None = None

    def sets_own_rules(self) -> bool:
        """Ставит ли контейнер свою защиту сам, до подъёма VPN: свой контейнер панели 1.27.0+ (awg-server/start.sh) с
        файлом стража рядом с конфигом. Поставленный не панелью — нет, и свой на образе до 1.27.0 — тоже: его start.sh
        стража не знает, а правила «до панели» прежнего вида ставил бы дня обновления (проверка Ф, Ф2-01). Их запуск
        панелью идёт через ворота порта (_docker, У7). Читается, пока контейнер работает, и запоминается (после stop
        файлов не прочитать)."""
        if self._own is None:
            start = self.read_file("/opt/amnezia/start.sh")
            if start is None and self.gone():
                return False                       # упал под рукой: не узнать — не запоминать (запуск пойдёт через ворота)
            guard = os.path.join(self.dir, routernet.GUARD_NAME.format(iface=self.iface))
            self._own = "awgr-guard" in (start or "") and self.read_file(guard) is not None
        return self._own

    _guard_cap: bool | None = None

    def guard_capable(self) -> bool:
        """Свой контейнер 1.27.0+: awg-server/start.sh сам ставит стража из файла рядом с конфигом. Файла может ещё не быть
        (новая установка, контейнер пересоздан с новым образом) — панель его пишет, а не только ставит стража в сеть: иначе
        после перезагрузки start.sh пошёл бы старой веткой (свой NAT), и клиенты до панели шли бы мимо маршрутизатора."""
        if self._guard_cap is None:
            self._guard_cap = "awgr-guard" in (self.read_file("/opt/amnezia/start.sh") or "")
        return self._guard_cap

    def _docker(self, action: str) -> None:
        """Запуск или перезапуск контейнера сервера самой панелью (кнопка, настройки сервера, копия, «интерфейс пропал»,
        смена движка). Контейнер, который правил панели сам не ставит, — через ворота порта, как запуск после
        перезагрузки (О1): без них клиенты, переподключившиеся раньше правил в новой сети, шли мимо выходов и
        «Блокировать» (проверка У, У7). Открывает их проход после правил; Docker отказал — сразу: контейнер не
        поднимался заново, а VPN был бы закрыт зря. Docker не ответил за срок — не открывать: контейнер может запуститься
        и позже; откроет проход, который увидит стража на месте."""
        ports = []
        if not self.sets_own_rules():
            try:
                info = docker_get(f"/containers/{urllib.parse.quote(self.name)}/json") or {}
            except (SysError, OSError):
                info = {}
            ports = _udp_ports(info)
            gate_need(ports)
        try:
            docker_api("POST", f"/containers/{urllib.parse.quote(self.name)}/{action}", timeout=40)
        except SysError:
            gate_open(ports=ports)          # только свои: ворота другого входа держат его до его стража (этап 2.2)
            raise

    def restart(self) -> None:
        self._docker("restart?t=3")

    def stop(self) -> None:
        self.sets_own_rules()                            # запомнить, пока работает: start() — уже без него
        docker_api("POST", f"/containers/{urllib.parse.quote(self.name)}/stop?t=3", timeout=40)

    def start(self) -> None:
        self._docker("start")

    def _iface_now(self) -> bool:
        return _iface_in(self.name, self.iface)          # после перезапуска у контейнера другой PID

    def change_port(self, old_port: int, new_port: int, old_conf: str | None) -> None:
        """Порт контейнера задан Docker'ом при создании: контейнер пересоздаётся с тем же содержимым и новым
        портом (recreate_with_port). Не поднялся — прежний контейнер обратно, с прежним конфигом."""
        recreate_with_port(self.name, self.dir, self.iface, old_port, new_port, old_conf,
                           gate=not self.sets_own_rules())

    def psk_for_new_client(self) -> str:
        # приложение AmneziaVPN использует один общий PSK на всех клиентов
        psk = (self.read_file(f"{self.dir}/wireguard_psk.key") or "").strip()
        return psk if awgserver.KEY_RE.match(psk) else local_awg(["genpsk"])


class HostTarget(Target):
    kind = "host"

    def __init__(self, iface: str):
        super().__init__("host", 1, iface, f"{config.HOST_AWG_DIR}/{iface}.conf", "host")
        self.exists = os.path.exists(self.host_path(self.conf_path))
        # сервер WireGuard на хосте (1.27.0, этап 2.2, часть 3; Engine._sync_wg_input): wg — работающая служба (WgHostTarget)
        # или None; wg_net — подсеть его клиентов из конфига на диске, пока WireGuard включён, — и пока служба ещё не
        # запущена или перезапускается: правила панели смотрят awgw0 раньше, чем сервер на нём поднимется; wg_files — его
        # файлы на диске (WgFiles), пока wg_net известна: список его клиентов — оттуда при любом состоянии службы
        self.wg: Target | None = None
        self.wg_net: str | None = None
        self.wg_files: Target | None = None
        # вход SOCKS5 (этап 2.4, часть 3б; Engine._sync_socks_input): тем же видом — работающий (SocksTarget), подсеть
        # пользователей из файла на диске, пока он включён, и его файлы (SocksFiles)
        self.socks: Target | None = None
        self.socks_net: str | None = None
        self.socks_files: Target | None = None
        self.off: dict[str, Target] = {}        # выключенные WireGuard и SOCKS5 — их файлы (Engine._off_server; этап 3.2, часть 4)
        # режим хоста (этап 2.4, часть 3в2): адреса «кабеля» входа SOCKS5 к хосту этого прохода (socksbox.cable_layout) —
        # адрес хоста в нём слушают DNS на сервере и посредник, через него страж ведёт пользователей
        self.socks_lay: dict | None = None

    @property
    def key(self) -> str:
        return f"host:{self.iface}"

    @property
    def unit(self) -> str:
        """Служба systemd этого сервера: AmneziaWG — awg-quick@<интерфейс> (UNIT_TEXT)."""
        return f"awg-quick@{self.iface}"

    def native(self, cmd, **kw):
        return run(["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"] + cmd, **kw)

    sync_tmp = "/run/awgr-sync.conf"

    def is_up(self) -> bool:
        return self.native(["ip", "link", "show", self.iface], check=False).returncode == 0

    def _iface_now(self) -> bool:
        """Для stays_up: интерфейс есть **и слушает порт своего конфига**. amneziawg-go, которому порт занят (другой
        программой — между проверкой у поля и запуском, или пока AmneziaWG был выключен), поднимает интерфейс на случайном
        порту: «поднялся», а клиенты не подключаются, и возврат прежних настроек не случался бы (стенд части 1г этапа 2.3:
        служба на 35568 вместо порта конфига). Не прочиталось — как раньше, только интерфейс."""
        return self.is_up() and self.own_port()

    def own_port(self) -> bool:
        """Интерфейс слушает порт своего конфига (и присмотр прохода: _watch_server, Я6а.16)."""
        try:
            want = awgserver.port_of(self.read_file(self.conf_path) or "")
        except AttributeError:          # цель без файлов (подделка теста через __new__): как раньше
            return True
        if not want:
            return True
        try:
            got = (self.native([self.awg_bin, "show", self.iface, "listen-port"], check=False, timeout=10).stdout
                   or "").strip()
        except (OSError, subprocess.SubprocessError, SysError):
            return True
        return not got.isdigit() or int(got) == want

    def _lost_rules(self) -> None:
        """Сервер запускают снова, а его интерфейс пропал сам (amneziawg-go завершён при нехватке памяти): PostDown не выполнял никто,
        и набор правил его PostUp лежит до сих пор — запуск добавил бы ещё один, и так каждый раз, до перезагрузки (Ш1.08)."""
        if not self.is_up():
            sc = _host_conf(self)
            _drop_rules(self.native, awgserver.hook_rules(sc, self.iface) if sc is not None else [])

    starts: dict[str, int] = {}         # интерфейс → сколько раз панель запускала его службу: у хоста key при перезапуске прежний (Я8б.11)

    def _starting(self) -> None:
        self._lost_rules()
        HostTarget.starts[self.iface] = HostTarget.starts.get(self.iface, 0) + 1

    def restart(self) -> None:
        self._starting()
        unit = self.unit
        if self.native(["systemctl", "cat", unit], check=False).returncode == 0:
            self.native(["systemctl", "restart", unit], timeout=60)
        else:
            self.native(["awg-quick", "down", self.iface], check=False, timeout=30)
            self.native(["awg-quick", "up", self.iface], timeout=60)

    def _unit(self) -> str | None:
        unit = self.unit
        return unit if self.native(["systemctl", "cat", unit], check=False).returncode == 0 else None

    def starting(self) -> bool:
        """Служба сервера ещё запускается: `awg-quick up` идёт (у Type=oneshot — activating) — интерфейс уже есть, а
        ключи, адреса, маршрут на каждого клиента и последним PostUp — ещё нет (проверка У, У3). Без службы — False."""
        unit = self._unit()
        return bool(unit) and (self.native(["systemctl", "is-active", unit], check=False).stdout or "").strip() \
            == "activating"

    def stop(self) -> None:
        unit = self._unit()
        if unit:
            self.native(["systemctl", "stop", unit], timeout=60)
        else:
            self.native(["awg-quick", "down", self.iface], check=False, timeout=30)

    def start(self) -> None:
        self._starting()
        unit = self._unit()
        if unit:
            self.native(["systemctl", "start", unit], timeout=60)
        else:
            self.native(["awg-quick", "up", self.iface], timeout=60)



UNIT_STOP_SECS = 10         # сколько ждать systemd, пока он останавливает службу сервера на хосте (unit_off)


DROP_MAX = 200              # копий одного правила _drop_rules снимает за раз: проверка, которая отвечает «есть» всегда, — не вечный цикл


def rule_cmd(cmd: str) -> str:
    """Команда из PostUp человека — своей оболочкой внутри сценария панели: непонятный кусок (лишняя скобка) роняет только себя, а не
    все строки ниже (Я1б.15). pipefail — чтобы за `iptables -C … | logger` отвечала iptables, а не logger (Т5, Я14.07)."""
    return f"bash -o pipefail -c {shlex.quote(cmd)} >/dev/null 2>&1"


def _drop_rules(native, rules: list[tuple[str, str]]) -> None:
    """Правила iptables из PostUp сервера (awgserver.hook_rules) — прочь, по факту и сколько бы их ни было: их PostDown не
    выполнился. Не вышло или не успело — в журнал, и дальше: лишнее разрешающее правило не мешает ни запустить сервер, ни
    остановить, а отказ здесь не давал ни того, ни другого (Я14.07)."""
    if not rules:
        return
    try:
        native(["bash", "-c", "\n".join(
            f"n=0; while [ $((n += 1)) -le {DROP_MAX} ] && {rule_cmd(chk)}; do {rule_cmd(chk.replace(' -C ', ' -D ', 1))} || break; done"
            for _, chk in rules)], check=False, timeout=15)
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("the server's own firewall rules: %s", msg_of(e))


def unit_off(native, unit: str, iface: str, sc: awgserver.ServerConf | None = None, quick: str | None = None) -> bool:
    """Остановить сервер на хосте и убрать его из автозапуска — за UNIT_STOP_SECS, что бы ни делал systemd (Ч2а5.03, Ч2а5.04).
    Решает интерфейс, а не ответ systemd: служба, чья остановка зависла или кончилась ошибкой, свою `wg-quick down` не
    выполняет, и интерфейс оставался поднятым с открытым портом, а «убрать всё» — с NAT, по которому клиенты удалённого сервера
    шли прямо в интернет. Ждали её минуту под замком движка, и всё это время панель не сохраняла ничего. Теперь: срок вышел
    (или systemd отказал, или служба уже «failed») — интерфейс прочь, за ним правила его PostUp (sc — конфиг), а зависшая
    остановка прерывается: доводить ей нечего, а пока она висит, службу не запустить снова. Интерфейса уже нет, а служба ещё
    останавливается — не трогать: это PostDown человека; не останавливается — правила прочь и тогда: у погибшей программы сервера
    PostDown не выполнился, и после каждой гибели их на набор больше (Ш1.08). quick — программа для интерфейса, поднятого без службы (awg-quick: его
    PostDown выполнится). → остановил ли systemd сам (нет — сервера всё равно уже нет); интерфейс не ушёл — SysError."""
    up = lambda: native(["ip", "link", "show", iface], check=False, timeout=10).returncode == 0  # noqa: E731
    ok, hung = False, False
    try:
        # disable — первым: перезагрузка между ним и остановкой службу не поднимет
        p = native(["systemctl", "disable", "--now", unit], check=False, timeout=UNIT_STOP_SECS)
        ok = p.returncode == 0
        if not ok:
            log.warning("%s: systemctl: %s", unit, (p.stderr or "").strip()[:200])
    except (OSError, subprocess.SubprocessError) as e:
        hung = True
        log.warning("%s: %s", unit, msg_of(e))
    if not ok:
        native(["rm", "-f", f"/etc/systemd/system/multi-user.target.wants/{unit}.service"], check=False, timeout=10)
    rules = awgserver.hook_rules(sc, iface) if sc is not None else []
    if not up():
        if ok or (native(["systemctl", "is-active", unit], check=False, timeout=10).stdout or "").strip() != "deactivating":
            _drop_rules(native, rules)
        return ok
    log.warning("%s: %s is still up — the panel takes it down", unit, iface)
    if quick and not hung:
        try:
            native([quick, "down", iface], check=False, timeout=UNIT_STOP_SECS)
        except (OSError, subprocess.SubprocessError) as e:
            log.warning("%s: %s", unit, msg_of(e))
    if up():
        native(["ip", "link", "del", iface], check=False, timeout=10)
    _drop_rules(native, rules)
    if hung:
        native(["systemctl", "kill", "--signal=SIGKILL", unit], check=False, timeout=10)
    if up():
        raise SysError(Msg("sys.unit_stays", unit=unit))
    return False


def unit_ready(native, unit: str, iface: str, sc: awgserver.ServerConf | None = None) -> None:
    """Перед запуском службы сервера на хосте: интерфейс, оставшийся от остановки, которую systemd не довёл, — прочь (wg-quick up
    ответил бы «already exists»), с правилами его PostUp — иначе они встали бы вторым разом. Правила — и когда интерфейса уже нет
    (программа сервера погибла, Ш1.08). Прежняя остановка ещё идёт — отказ сразу, а не минута ожидания под замком движка: проход
    попробует снова."""
    state = (native(["systemctl", "is-active", unit], check=False, timeout=10).stdout or "").strip()
    if state == "deactivating":
        raise SysError(Msg("sys.unit_stopping", unit=unit))
    if state in ("inactive", "failed", "unknown"):
        if native(["ip", "link", "show", iface], check=False, timeout=10).returncode == 0:
            log.warning("%s: %s is up without it — removed before the start", unit, iface)
            native(["ip", "link", "del", iface], check=False, timeout=10)
        _drop_rules(native, awgserver.hook_rules(sc, iface) if sc is not None else [])


WG_UNIT = "awg-router-wg"                   # служба сервера WireGuard на хосте (wginput.unit_text)
WG_UNIT_PATH = f"/etc/systemd/system/{WG_UNIT}.service"
WG_BIN = f"{WG_BIN_DIR}/wg"                 # wg панели на хосте (WgHostTarget.awg_bin)


class WgHostTarget(HostTarget):
    """Сервер обычного WireGuard на хосте (1.27.0, этап 2.2, часть 3): служба WG_UNIT, интерфейс config.WG_IFACE, конфиг —
    в той же папке, что у входа WireGuard в режиме контейнера (<установка>/awg-server/wg): переход в режим хоста оставляет
    тот же сервер — ключ, порт, подсеть, клиенты (их конфиги работают дальше). Служба — wginput.unit_text: правила панели
    или её правила «до панели» — до сервера, без них он не запускается (WireGuard работает только с панелью). Сервер —
    WireGuard ядра (wg-quick); где ядро его не умеет — awg-quick (модуль AmneziaWG или amneziawg-go без маскировки):
    чем настраивать, панель узнаёт по виду интерфейса."""
    proto = "wg"
    sync_tmp = "/run/awgr-sync-wg.conf"     # свой: синхронизация двух серверов не пишет в один файл

    def __init__(self, hd: str):
        Target.__init__(self, "host", 1, config.WG_IFACE, f"{hd.rstrip('/')}/{config.WG_IFACE}.conf", "host")
        self.exists = os.path.exists(self.host_path(self.conf_path))
        self.wg, self.wg_net = None, None

    @property
    def unit(self) -> str:
        return WG_UNIT

    def host_path(self, p: str) -> str:
        return config.HOST_ROOT + p                 # как wginput: его папка — путь на хосте

    @property
    def awg_bin(self) -> str:
        if getattr(self, "_bin_ok", False):
            return self._bin
        p = self.native(["ip", "-d", "-j", "link", "show", self.iface], check=False)
        kind = ""
        try:
            kind = ((json.loads(p.stdout or "[]") or [{}])[0].get("linkinfo") or {}).get("info_kind") or ""
        except (ValueError, TypeError, AttributeError, IndexError):
            pass
        if not kind:
            return WG_BIN                   # интерфейса ещё нет — не запоминать
        # wg панели — по полному пути из своей папки (Ц2-03): «wg» по имени — то, что найдётся в PATH хоста
        self._bin, self._bin_ok = (WG_BIN if kind == "wireguard" else "awg"), True
        return self._bin

    def restart(self) -> None:
        self._lost_rules()
        self.native(["systemctl", "restart", self.unit], timeout=60)

    def psk_for_new_client(self) -> str:
        return local_awg(["genpsk"])


class WgFiles(Target):
    """Файлы сервера WireGuard в его папке на хосте (wginput.host_dir): конфиг и имена клиентов читаются при любом
    состоянии его контейнера или службы. Список клиентов WireGuard для движка — отсюда, пока подсеть сервера известна
    (t.wg_net), а живые данные — только у работающего сервера (server_of(t, "wg")): у двух половин одного решения один
    источник. Иначе в проход, где сервер перезапускается, запускается панелью или Docker не ответил, правила стояли с его
    подсетью, но без личных «Блокировать» и выходов его клиентов (проверка Ц, Ц1-02 и Ц2-01: 75–89 запросов к сайту)."""
    kind = "files"
    proto = "wg"

    def __init__(self, hd: str):
        Target.__init__(self, "wg-files", 0, config.WG_IFACE, f"{hd.rstrip('/')}/{config.WG_IFACE}.conf", "")

    def host_path(self, p: str) -> str:
        return config.HOST_ROOT + p                 # как wginput: его папка — путь на хосте

    def gone(self) -> bool:
        return False

    def dump(self) -> dict:
        raise SysError("WireGuard: files only, no running server")

    def sync(self, sc: awgserver.ServerConf) -> None:
        """Сервер выключен (этап 3.2, часть 4): клиента записали в файл — включённый прочитает его при запуске."""

    def ns(self, cmd, **kw):
        raise SysError("WireGuard: files only, no running server")

    native = ns


class SocksFiles(Target):
    """Файлы входа SOCKS5 в его папке на хосте (socksbox.host_dir; этап 2.4, часть 3б): файл панели (подсеть, порт,
    пользователи — тем же видом, что конфиг сервера WireGuard) и имена — при любом состоянии контейнера входа. Пользователи
    для движка (их адреса, личные правила, лимиты) — отсюда, пока подсеть известна (t.socks_net): как WgFiles (Ц1-02)."""
    kind = "files"
    proto = "socks"

    def __init__(self, hd: str):
        Target.__init__(self, "socks-files", 0, "lo", f"{hd.rstrip('/')}/socks.conf", "")
        self.hd = hd

    def host_path(self, p: str) -> str:
        return config.HOST_ROOT + p                 # как socksbox: его папка — путь на хосте

    def gone(self) -> bool:
        return False

    def dump(self) -> dict:
        return {}                                   # живых данных VPN у прокси нет (онлайн — stats программы, часть 4)

    def ns(self, cmd, **kw):
        raise SysError("SOCKS5: files only, no running server")

    native = ns

    def sync(self, sc: awgserver.ServerConf) -> None:
        """Пользователи — программе сразу (этап 2.4, часть 3б2): файл её настроек и reload (socksbox.apply_users). Контейнер
        перезапускается — программа прочтёт файл при запуске."""
        from . import socksbox
        socksbox.apply_users(self.hd, sc)


class SocksTarget(Target):
    """Работающий вход SOCKS5 (этап 2.4, часть 3б): контейнер config.SOCKS_NAME, его сеть (страж, маршрут local
    пользователей) — через ns. Файлы — его папка на хосте (SocksFiles), не внутри контейнера."""
    kind = "socks"
    proto = "socks"

    def __init__(self, name: str, pid: int, hd: str, started: str):
        Target.__init__(self, name, pid, "lo", f"{hd.rstrip('/')}/socks.conf", started)
        self.hd = hd

    def host_path(self, p: str) -> str:
        return config.HOST_ROOT + p

    def gone(self) -> bool:
        return not os.path.isdir(f"/proc/{self.pid}/root/")      # не по host_path: файлы входа — на хосте, они есть и у мёртвого

    def dump(self) -> dict:
        return {}

    def sync(self, sc: awgserver.ServerConf) -> None:
        """Как «awg syncconf» у сервера VPN (этап 2.4, часть 3б2): новые, выключенные, удалённые пользователи и новый пароль —
        файлом настроек программы и её reload, без перезапуска: обрываются соединения только того, кого это касается."""
        from . import socksbox
        socksbox.apply_users(self.hd, sc)


class AwgOff(Target):
    """Сервер AmneziaWG выключен (1.27.0, этап 2.3, часть 1б; Р3, С7): его контейнер остановлен (режим контейнера) или служба
    awg-quick@awg0 остановлена (режим хоста). Остаются файлы: конфиг с ключами и клиентами, имена — их читают и пишут (список
    клиентов, конфиги, добавить, удалить, отключить по сроку — всё на диске; сервер прочитает при включении), живого нет:
    интерфейса нет (dump, is_up), синхронизировать не с чем (sync — ничего), перезапуск, запуск и смена порта — отказ
    «выключен» (включает его только выключатель — Engine._sync_awg_switch). base_kind — чем он был бы включённым
    (container, host): так его видят копия и «Где работает». Файлы своего контейнера и сервера на хосте — на диске хоста
    (path_of), контейнера, поставленного не панелью, — через Docker (GET/PUT …/archive работают и у остановленного).
    hand — выключатель «включён», а контейнер остановлен командой Docker (`docker stop`, этап 2.3, часть 1г; ответ владельца
    2026-12-07 08:38): цель как у выключенного — маршрутизатор, выходы и сервер WireGuard работают дальше, а не «контейнера
    нет»; запускает его только человек (или Docker при своём перезапуске), отказ на запуск — «остановлен командой Docker».
    down — почему контейнер не запускается (порт занят; Msg или слова Docker): он включён и не остановлен руками, а лежит
    (awg_down, Ш3.10); None — не тот случай. Цель та же, запускать его панель пробует сама.
    missing — контейнера нет вовсе (`docker system prune` удаляет и выключенный; awg_gone) или сервера нет на хосте (Ч2а2.01): цель
    та же — WireGuard, SOCKS5 и их выключатели работают дальше. Файлы своего контейнера лежат на диске — сервер из них, вернёт
    его установщик; файлов нет (ключи были внутри контейнера, поставленного не панелью) — exists ложно: клиентов AmneziaWG нет."""
    kind = "off"
    proto = "awg"

    def __init__(self, name: str, iface: str, conf_path: str, base_kind: str, path_of=None, started: str = "",
                 hand: bool = False, missing: bool = False, down: Msg | str | None = None):
        Target.__init__(self, name, 0, iface, conf_path, started)
        self.base_kind = base_kind
        self.hand = hand
        self.missing = missing
        self.down = down
        self._path_of = path_of
        self.exists = self.read_file(conf_path) is not None

    def off_msg(self) -> Msg:
        """Почему живого сервера нет: выключен выключателем, остановлен командой Docker, не запускается или его контейнера нет."""
        if self.down is not None:
            return Msg("ev.awg_down", error=self.down)
        if self.missing:
            return Msg("sys.host_no_server" if self.base_kind == "host" else "srv.awg_gone")
        return Msg("srv.awg_stopped") if self.hand else Msg("srv.awg_off")

    @property
    def key(self) -> str:
        if self.down is not None:
            return f"down:{self.name}"              # без времени: каждая неудачная попытка запуска — та же беда, а не новая
        return f"{'gone' if self.missing else 'hand' if self.hand else 'off'}:{self.name}:{self.started}"

    def host_path(self, p: str) -> str:
        hp = self._path_of(p) if self._path_of else None
        return hp or f"/nonexistent/awgr-off{p}"        # через Docker: на диске панели такого пути нет (unlink — мимо)

    def gone(self) -> bool:
        return False

    def read_file(self, p: str) -> str | None:
        if self._path_of and self._path_of(p):
            return Target.read_file(self, p)
        return None if self.missing else _archive_read(self.name, p)

    def write_files(self, files: list[tuple[str, str, int]]) -> None:
        if self._path_of and all(self._path_of(p) for p, _, _ in files):
            Target.write_files(self, files)
            return
        if self.missing:
            raise SysError(self.off_msg())
        d = os.path.dirname(files[0][0])            # конфиг и имена — рядом: одним архивом
        try:
            docker_api("PUT", f"/containers/{urllib.parse.quote(self.name)}/archive?path={urllib.parse.quote(d)}",
                       body=_tar([(os.path.basename(p), text, mode) for p, text, mode in files]), timeout=30)
        except (SysError, OSError) as e:
            raise OSError(f"{self.name}: {files[0][0]}: {e}") from None

    def keep_copy(self, p: str) -> str:
        if self._path_of and self._path_of(p):
            return Target.keep_copy(self, p)
        to = f"{p}.before-{time.strftime('%Y%m%d-%H%M%S')}"     # через Docker — текстом
        self.write_files([(to, self.read_file(p) or "", 0o600)])
        return to

    def ns(self, cmd, **kw):
        raise SysError(self.off_msg())

    def native(self, cmd, **kw):
        raise SysError(self.off_msg())

    def dump(self) -> dict:
        raise SysError(self.off_msg())

    def sync(self, sc: awgserver.ServerConf) -> None:
        """Пиры — только на диске: выключенный сервер прочитает конфиг при включении."""

    def is_up(self) -> bool:
        return False

    def stays_up(self, secs: float = None, hold: float = None) -> bool:
        return False

    def restart(self) -> None:
        raise SysError(self.off_msg())

    def start(self) -> None:
        raise SysError(self.off_msg())

    def stop(self) -> None:
        pass                                    # и так стоит

    def change_port(self, old_port: int, new_port: int, old_conf: str | None) -> None:
        raise SysError(self.off_msg())          # выключенному порт меняется на диске, применит включение (часть 1г)

    def psk_for_new_client(self) -> str:
        # контейнер приложения AmneziaVPN — его общий PSK (как ContainerTarget), сервер на хосте и свой — новый
        psk = (self.read_file(f"{self.dir}/wireguard_psk.key") or "").strip() if self.base_kind == "container" else ""
        return psk if awgserver.KEY_RE.match(psk) else local_awg(["genpsk"])


def _archive_read(name: str, p: str) -> str | None:
    """Файл контейнера через Docker (GET /containers/<имя>/archive) — и у остановленного. Нет файла или Docker не ответил —
    None (как «не прочитался» у работающего)."""
    import io
    import tarfile
    q = urllib.parse.quote
    conn = _UnixHTTP(config.DOCKER_SOCK, 15)
    try:
        conn.request("GET", f"/containers/{q(name)}/archive?path={q(p)}")
        r = conn.getresponse()
        data = r.read()
        if r.status != 200:
            return None
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            m = next((x for x in tf.getmembers() if x.isfile()), None)
            f = tf.extractfile(m) if m is not None else None
            return f.read().decode("utf-8", "replace") if f is not None else None
    except (OSError, tarfile.TarError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _archive_list(name: str, d: str) -> list[str]:
    """Имена файлов папки контейнера (через Docker, и у остановленного): [] — нет или не ответил."""
    import io
    import tarfile
    q = urllib.parse.quote
    conn = _UnixHTTP(config.DOCKER_SOCK, 15)
    try:
        conn.request("GET", f"/containers/{q(name)}/archive?path={q(d)}")
        r = conn.getresponse()
        data = r.read()
        if r.status != 200:
            return []
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            return [os.path.basename(x.name) for x in tf.getmembers() if x.isfile()]
    except (OSError, tarfile.TarError, http.client.HTTPException):
        return []
    finally:
        conn.close()


def awg_off_container(name: str, hand: bool = False) -> AwgOff:
    """Остановленный вход AmneziaWG (выключен; hand — остановлен командой Docker при включённом выключателе) — его файлы.
    Свой контейнер держит папку сервера томом на диске хоста (routernet.input_dir) — оттуда; поставленный не панелью —
    через Docker. Конфиг — как у работающего (_container_target): AWG_IFACE или первый *.conf, awg0 — первым."""
    info = docker_get(f"/containers/{urllib.parse.quote(name)}/json") or {}
    if not info:
        raise SysError(Msg("sys.container_missing", name=name))
    host = None
    for m in info.get("Mounts") or []:
        if m.get("Destination") == config.AWG_DIR and m.get("Type") == "bind" and m.get("Source"):
            host = config.HOST_ROOT + "/" + m["Source"].strip("/")
    if config.AWG_IFACE:
        iface = config.AWG_IFACE
    else:
        confs = _confs(os.listdir(host) if host and os.path.isdir(host) else _archive_list(name, config.AWG_DIR))
        if not confs:
            raise SysError(Msg("sys.no_conf", name=name, dir=config.AWG_DIR))
        iface = confs[0][:-5]
    root = config.AWG_DIR.rstrip("/") + "/"

    def path_of(p: str) -> str | None:
        return host + "/" + p[len(root):] if host and p.startswith(root) else None
    st = info.get("State") or {}
    return AwgOff(name, iface, f"{root}{iface}.conf", "container", path_of, st.get("FinishedAt") or "", hand=hand)


def awg_hand_stopped() -> str | None:
    """Контейнер AmneziaWG остановлен командой Docker (`docker stop`, `docker kill`), а выключатель «включён» (этап 2.3, часть
    1г; ответ владельца 2026-12-07 08:38): → его имя. Цель тогда — как у выключенного (AwgOff с hand): маршрутизатор, выходы и
    WireGuard работают дальше, а не «контейнера нет» (иначе у клиентов WireGuard останавливались выходы). Упавший сам (нет
    «kill» в журнале Docker), перезапускающийся, созданный и не запущенный — None: как раньше (поднимет Docker или панель;
    правила на миг падения не пересобираются). И с AWG_CONTAINER в .env. После перезапуска Docker «руками» не действует
    (_stopped_by_hand): тогда его запускает Docker (своему — always) или панель (контейнеру приложения)."""
    name = config.AWG_CONTAINER or find_amnezia_any()
    if not name:
        return None
    try:
        info = docker_get(f"/containers/{urllib.parse.quote(name)}/json")
    except (SysError, OSError):
        return None
    st = (info or {}).get("State") or {}
    if not info or st.get("Running") or st.get("Restarting") or st.get("Status") != "exited":
        return None
    return name if _stopped_by_hand(info) else None


AWG_FALL_SECS = 15      # с: контейнер AmneziaWG лежит меньше — ждать: упавший Docker поднимает за секунды (awg_down)
AWG_START_EVERY = 60    # с: не чаще панель пробует запустить его сама
PORT_BUSY = re.compile(r"(?i)port is already allocated|address (?:already )?in use")      # слова Docker и системы
_fallen: dict = {"name": None, "since": 0.0, "tried": None, "error": ""}     # кто лежит, с какого времени, попытка, её ошибка


def why_down(e: BaseException | str, port: int | None) -> Msg | str:
    """Почему сервер не запустился: порт занят другой программой — готовой строкой, а не словами Docker по-английски (Я6а.18), остальное —
    как сказано. e — ошибка или её текст."""
    if port and PORT_BUSY.search(str(e)):
        return Msg("srv.port_busy", port=port)
    return msg_of(e)


class AwgFalling(SysError):
    """Контейнер AmneziaWG включён и не работает, но ещё меньше AWG_FALL_SECS, а прежняя цель жива: её не трогать."""


def awg_down(ready=None, live: bool = False) -> AwgOff | bool | None:
    """Контейнер AmneziaWG есть, выключатель «включён», руками его не останавливали, а он не работает (Ш3.10): Docker после
    перезагрузки не смог его запустить — порт заняла другая программа (второй раз он не пробует), — или контейнер падает по
    кругу. Панель тогда теряла цель: выходы вставали и у клиентов WireGuard и SOCKS5, «Сервер» пустел, и само ничего не
    возвращалось, даже когда порт освобождался. → сервер из его файлов (AwgOff, down — причина): остальное работает, как без
    выключенного; True — сейчас запустился (искать заново); None — контейнера нет, он работает или им занят установщик. live —
    прежняя цель прохода жива: меньше AWG_FALL_SECS — AwgFalling, пусть поднимет Docker; нет её (панель или Docker только что
    запустились) — ждать нечего, выходы клиентов WireGuard и SOCKS5 и так стоят. Раз в AWG_START_EVERY — пробует запустить:
    поставленный не панелью — через ворота порта, как любой его запуск панелью (О1, У7), и если автозапуск ему не выключил
    человек; того, чей автозапуск выключила панель, запускает start_app_container. ready — маршрутизатор до запуска (Ф1-01)."""
    from . import selfupdate          # selfupdate импортирует system: здесь — при вызове
    name = config.AWG_CONTAINER or find_amnezia_any()
    info = docker_get(f"/containers/{urllib.parse.quote(name)}/json") if name else None
    st = (info or {}).get("State") or {}
    if not info or st.get("Running") and st.get("Pid") or selfupdate.installer_running() or _mode_move_marked():
        return None
    now = time.monotonic()
    if _fallen["name"] != name:
        _fallen.update(name=name, since=now, tried=None, error="")
    if live and now - _fallen["since"] < AWG_FALL_SECS:
        raise AwgFalling(Msg("sys.container_stopped", name=name))
    if not st.get("Restarting") and (_fallen["tried"] is None or now - _fallen["tried"] >= AWG_START_EVERY):
        _fallen["tried"] = now
        if _awg_start_again(name, info, ready):
            return True
    why = _fallen["error"] or str(st.get("Error") or "") or f"exit code {st.get('ExitCode')}"
    ports = _udp_ports(info)
    srv = awg_off_container(name)
    srv.down = Msg("sys.gate_failed", error=_gate["why"]) if ports and _gate.get("why") else \
        why_down(why, ports[0] if ports else None)
    return srv


def _awg_start_again(name: str, info: dict, ready) -> bool:
    """Запустить лежащий контейнер AmneziaWG (awg_down). Не вышло — причина в _fallen; Docker отказал — ворота открыть
    (порт держит чужая программа, Ч6.24), не ответил — нет: контейнер может запуститься и позже. Docker успел запустить его
    раньше (304) — тоже вышло."""
    own = _own_mount(info)
    pol = ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no"
    if name in _app_saved() or pol == "no" and not own:
        return False
    if ready is not None:
        ready()
    ports, shut = [] if own else _udp_ports(info), False
    try:
        gate_need(ports)
        shut = True
        docker_api("POST", f"/containers/{urllib.parse.quote(name)}/start", timeout=40)
    except (SysError, OSError) as e:
        if "HTTP 304" not in str(e):
            if isinstance(e, SysError) and shut:
                gate_open(ports=ports)
            if _fallen["error"] != str(e):
                log.warning("AmneziaWG: container %s doesn't start: %s", name, e)
            _fallen["error"] = str(e)
            return False
    log.warning("AmneziaWG: container %s was down (a reboot or a crash): started by the panel", name)
    return True


def awg_gone(hand: bool = False) -> AwgOff | None:
    """Режим контейнера: контейнера AmneziaWG нет ни в каком виде (Ч2а2.01). Выключенный — остановленный контейнер (а у новой
    установки — ни разу не запущенный), и обычная уборка диска `docker system prune` его удаляет; удаляют и руками. Панель
    тогда теряла цель: выходы клиентов WireGuard и SOCKS5 вставали, вкладка «Сервер» пустела, а выключенный SOCKS5 держал порт
    открытым. → сервер из его файлов (AwgOff, missing), hand — выключатель AmneziaWG «включён»; None — контейнер есть (упал,
    перезапускается, переименован прерванной сменой порта — его вернёт recover_renamed) или его сейчас пересоздаёт установщик.
    Docker не ответил — исключение: «не знаю», а не «нет»."""
    from . import selfupdate          # selfupdate импортирует system: здесь — при вызове
    # переход режима оборван: сервер вернёт recover_renamed или следующий запуск установщика. Но если он уже на хосте, своего
    # контейнера не будет, и ждать нечего: маршрутизатор, WireGuard и SOCKS5 работают без него (Ч4б.02)
    moved = bool(_cut_move_name()) and _served_by_host()
    if selfupdate.installer_running() or _mode_move_marked() and not moved:
        return None
    name = config.AWG_CONTAINER
    if name:
        if docker_get(f"/containers/{urllib.parse.quote(name)}/json") is not None:
            return None
    else:
        mark = _port_mark_get().get("old")
        for n in {x.lstrip("/") for c in docker_get("/containers/json?all=1") or [] for x in c.get("Names", [])}:
            # сервер уже на хосте — отложенные не в счёт все: и контейнер приложения давнего переноса («-app-») вернулся бы зря
            if n in ("amnezia-awg", "amnezia-awg2") if moved else \
                    n.startswith("amnezia-awg") and (n == mark or not _ASIDE.fullmatch(n)):
                return None
        name = awg_off_load().get("name") or "amnezia-awg2"
    host = _own_server_dir()
    iface = config.AWG_IFACE or "awg0"
    if host and not config.AWG_IFACE:
        iface = next(iter(_confs(os.listdir(host))), "awg0.conf")[:-5]
    root = config.AWG_DIR.rstrip("/") + "/"
    return AwgOff(name, iface, f"{root}{iface}.conf", "container",
                  (lambda p: host + "/" + p[len(root):] if p.startswith(root) else None) if host else None,
                  hand=hand, missing=True)


def _own_server_dir() -> str | None:
    """Папка сервера своего контейнера на диске хоста (<установка>/awg-server/data) — когда последним сервером AmneziaWG был он:
    рядом с контейнером, поставленным не панелью (запись в app-autostart.json или запись выключателя «не свой»), в ней
    могут лежать файлы прежнего, давно заменённого сервера."""
    from . import selfupdate
    rec = awg_off_load()
    if _app_saved() or rec.get("mode") == "container" and not rec.get("own"):
        return None
    try:
        d = config.HOST_ROOT + os.path.join(selfupdate.host_dir(), "awg-server", "data")
    except Exception:  # noqa: BLE001 — папка установки не известна
        return None
    return d if os.path.isdir(d) else None


def _confs(names) -> list[str]:
    """Конфиги сервера среди имён файлов его папки: awg0 — первым (как _container_target)."""
    return sorted((n for n in names if n.endswith(".conf") and not n.startswith("awgr-")),
                  key=lambda n: (n != "awg0.conf", n))


def awg_off_host(t: "HostTarget") -> AwgOff:
    """Сервер AmneziaWG на хосте выключен (служба остановлена): его файлы — те же, что у HostTarget. Конфига нет (сервер ещё не
    создан или удалён руками) — missing: WireGuard и SOCKS5 работают без него (Ч2а2.01)."""
    return AwgOff("host", t.iface, t.conf_path, "host", t.host_path, "host", missing=not t.exists)


def awg_is_off(t) -> bool:
    """Сервер AmneziaWG этой цели выключен (Р3, С7): его подсеть не в правилах маршрутизатора, его интерфейс на хосте закрыт,
    его вход не ведётся (страж, ворота, «интерфейс пропал»)."""
    return isinstance(getattr(t, "server", None), AwgOff) if isinstance(t, Target) else False


def awg_absent(t) -> bool:
    """Сервера AmneziaWG нет совсем — ни контейнера, ни файлов (Ч2а2.01): «клиентов нет», а не «подсеть не прочиталась»."""
    s = getattr(t, "server", None) if isinstance(t, Target) else None
    return isinstance(s, AwgOff) and s.missing and not s.exists


def awg_place(t) -> str | None:
    """Подсеть AmneziaWG, рядом с которой выбирается подсеть нового сервера WireGuard или входа SOCKS5. Сервера AmneziaWG нет —
    место под него: та, с которой его создаст установщик. None — не прочиталась: новый сервер ждёт (Ц1-01)."""
    net = _client_net(server_of(t)) if t.kind == "host" else t.client_net()
    return net or (config.AWG_INIT_SUBNET if awg_absent(t) else None)


# ------------------------------------------- выключатель AmneziaWG (1.27.0, этап 2.3, часть 1б; Р3, С7)
# Запись «выключен» — что вернуть при включении: режим контейнера — имя контейнера, его политика перезапуска Docker и свой
# ли он; режим хоста — служба. Её же видит установщик (has_1270): откат ниже 1.27.0 и удаление панели включают AmneziaWG
# обратно (С17: старая панель выключателя не знает — иначе после отката у клиентов AmneziaWG не было бы VPN вовсе)
AWG_OFF = os.path.join(config.DATA_DIR, "awg-off.json")


def _fsync_dir(path: str) -> None:
    """Папка файла — на диск: без этого после пропажи питания может не оказаться самого файла."""
    from .store import fsync_dir          # store импортирует system: здесь — при вызове
    fsync_dir(os.path.dirname(path))


def awg_off_load() -> dict:
    try:
        with open(AWG_OFF) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def awg_off_save(rec: dict) -> None:
    tmp = AWG_OFF + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(rec, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, AWG_OFF)
    _fsync_dir(AWG_OFF)


def awg_off_drop() -> None:
    try:
        os.unlink(AWG_OFF)
    except FileNotFoundError:
        pass


# Выключенному AmneziaWG меняют порт, подсеть или маскировку (этап 2.3, часть 1г; «3. дорогой вариант» владельца 2026-12-07
# 08:38): новое — на диск, а в запись выключателя — конфиг, с которым сервер работал последним («last»), один раз: вторая
# правка не затирает «последний рабочий». Включение — «перезапуск с новыми настройками»: поднялся и держится — оставить; нет —
# раздел [Interface] «последнего рабочего» обратно (клиенты — нынешние) и запуск с ним
def awg_off_note(conf: str | None) -> bool:
    """Запомнить «последний рабочий» конфиг выключенного (до первой правки на стороне сервера). Записи выключателя нет — не
    запоминать (False): правка тогда применится без проверки, как раньше."""
    rec = awg_off_load()
    if not rec.get("mode") or not conf:
        return False
    if "last" not in rec:
        rec["last"] = conf
        awg_off_save(rec)
    return True


def awg_off_last(rec: dict | None = None) -> awgserver.ServerConf | None:
    """«Последний рабочий» конфиг выключенного AmneziaWG (None — правок на стороне сервера не было)."""
    rec = awg_off_load() if rec is None else rec
    text = rec.get("last")
    return awgserver.parse(text) if isinstance(text, str) and text.strip() else None


def awg_off_forget(last: str | None = None) -> None:
    """Копию восстановили выключенному: «последний рабочий» прежнего сервера (может быть с другим ключом) больше не
    возвращать. Порт из копии другой — last, тот же конфиг на прежнем порту: включение сделает то же, что после смены порта
    выключенному (Ч6.05: свой контейнер — с новым портом, на хосте — порт в ufw), а не выйдет — сервер из копии останется на
    прежнем; откат и удаление вернут тот порт, который публикует Docker."""
    rec = awg_off_load()
    if last and rec.get("mode"):
        rec["last"] = last
        awg_off_save(rec)
    elif rec.pop("last", None) is not None:
        awg_off_save(rec)


def awg_off_pending_back() -> str | None:
    """Откат ниже 1.27.0 и удаление панели (часть 1г): правки на стороне сервера, ждавшие включения, — прочь, раздел
    [Interface] «последнего рабочего» обратно (клиенты — нынешние). Прежняя версия выключателя не знает и запускает сервер
    как есть: с новым портом в конфиге контейнер, которому Docker публикует прежний, не принимал бы никого (а без панели —
    тем более). → строка для установщика (по-английски) или None (правок не было)."""
    rec = awg_off_load()
    last = awg_off_last(rec)
    if last is None:
        return None
    try:
        if rec.get("mode") == "container" and rec.get("name"):
            srv = awg_off_container(rec["name"])
        elif rec.get("mode") == "host":
            srv = HostTarget(config.AWG_IFACE or "awg0")
        else:
            return None
        text = srv.read_file(srv.conf_path)
        cur = awgserver.parse(text) if text else None
        stays = cur is not None and not cur.fits(last)      # клиенты — из новой подсети: она и остаётся (Ч6.12)
        if cur is not None and not cur.same_interface(last):
            srv.write_file(srv.conf_path, cur.with_interface(last).render())
    except (SysError, OSError) as e:
        return f"AmneziaWG: the port, subnet or masking changed while it was off could not be undone: {e}"
    rec.pop("last", None)
    awg_off_save(rec)
    if stays:
        return ("AmneziaWG: the port or masking changed while it was off are dropped — it starts with the ones it last ran with; "
                "its new subnet stays: its clients have their addresses there")
    return ("AmneziaWG: the port, subnet or masking changed while it was off are dropped — it starts with the settings it "
            "last ran with")


def awg_held_ports() -> list[int]:
    """Порты, которые держит выключенный AmneziaWG сверх порта в конфиге: порт «последнего рабочего» — к нему вернёт
    неудачное включение. Порт другого протокола их не берёт (одна проверка порта, wginput.port_problem): иначе возврат
    упёрся бы в занятый порт."""
    last = awg_off_last()
    return [last.port] if last is not None and last.port else []


def awg_held_nets() -> list[str]:
    """То же о подсети: подсеть «последнего рабочего» — к ней вернёт неудачное включение (подсеть другого протокола её не
    берёт, wginput.clash)."""
    last = awg_off_last()
    n = last.network if last is not None else None
    return [str(n.network)] if n is not None else []


CLOSED_GUARD = "# awgr-guard iface={iface} off=1\n"      # закрытый файл стража: start.sh не находит связь — отказ клиентам


def awg_switch_off_container(name: str) -> bool:
    """Выключить вход AmneziaWG (С7). Сначала запись: свой ли он (после остановки start.sh не прочитать) и — у своего — его
    политика перезапуска; своему — закрытый файл стража (запущенный руками до следующего прохода start.sh не пускает
    клиентов никуда); потом политика «no» (перезагрузка между шагами не должна поднять его снова; у контейнера,
    поставленного не панелью, — как всегда у него, app_autostart_off: его собственная политика — в app-autostart.json);
    потом остановка; и порт на хосте — воротами (Р3 «порт закрыт»: запущенный руками контейнер не панелью
    иначе до следующего прохода вёл бы клиентов своим NAT мимо маршрутизатора), пока его не занял кто-то другой (Ч6.24).
    Каждый проход — по факту: запущен руками — снова, ворот нет — снова. → True — остановили сейчас (был запущен)."""
    q = urllib.parse.quote(name)
    info = docker_get(f"/containers/{q}/json") or {}
    if not info:
        return False
    state = info.get("State") or {}
    pol = (info.get("HostConfig") or {}).get("RestartPolicy") or {}
    cur = pol.get("Name") or "no"
    rec = awg_off_load()
    if rec.get("mode") != "container" or rec.get("name") != name:
        own = None
        if state.get("Running") and state.get("Pid"):
            try:
                ct = _container_target(name)
                own = ct.sets_own_rules() or ct.guard_capable()
            except SysError:
                own = None
        if own is None:
            own = "awgr-guard" in (_archive_read(name, "/opt/amnezia/start.sh") or "")
        n = int(pol.get("MaximumRetryCount") or 0)
        # своему «no» ставит только эта функция (запись пропала, пока он был выключен): прежняя — «always», как у любого
        # своего. С «no» в записи включение, откат и удаление оставляли его без автозапуска — после перезагрузки VPN нет (Ч2а3.02)
        was = "always" if cur == "no" else f"{cur}:{n}" if cur == "on-failure" and n else cur
        rec = {"mode": "container", "name": name, "own": bool(own), "at": time.time(), "policy": was if own else "no"}
        awg_off_save(rec)                               # сначала запомнить: иначе вернуть было бы нечего
    if rec.get("own"):
        d = routernet.input_dir(name)
        iface = config.AWG_IFACE or "awg0"
        if d:
            path, text = os.path.join(d, routernet.GUARD_NAME.format(iface=iface)), CLOSED_GUARD.format(iface=iface)
            try:
                with open(path) as f:
                    same = f.read() == text
            except OSError:
                same = False
            if not same:
                fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                os.replace(path + ".tmp", path)
    if cur != "no":
        if rec.get("own"):
            docker_api("POST", f"/containers/{q}/update", body={"RestartPolicy": {"Name": "no"}})
        else:
            app_autostart_off(name)         # его политика — в app-autostart.json (вернёт удаление панели, как всегда)
    stopped = False
    if state.get("Running"):
        docker_api("POST", f"/containers/{q}/stop?t=3", timeout=40)
        log.info("AmneziaWG: off — %s is stopped and doesn't start by itself", name)
        stopped = True
    ports = _udp_ports(info)
    # порт выключенного держит чужая программа (его и выключили ради неё): ворота отбрасывали бы каждый её пакет, чьим бы он ни
    # был (Ч6.24). Наш контейнер тогда и руками не запустить — порт занят; освободится — ворота вернёт следующий проход.
    # Остановили только что — порт ещё держит сам Docker: решит следующий проход
    alien = [] if stopped else [p for p in ports if p in udp_held()]
    if alien and gate_ports() & set(alien):
        log.info("AmneziaWG: off, its port %s is used by another program — not closed any more", alien)
        gate_open(ports=alien, always=True)
    rest = [p for p in ports if p not in alien]
    if rest and not gate_has(rest):
        gate_close(rest)
    return stopped


def udp_held(paths=("/proc/net/udp", "/proc/net/udp6")) -> set[int]:
    """Порты UDP, которые сейчас слушает программа на хосте (панель — в его сети; опубликованный порт другого контейнера держит
    сам Docker). Сокет с собеседником — чей-то исходящий запрос со случайного порта, а не служба."""
    out = set()
    for path in paths:
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    x = line.split()
                    if len(x) > 2 and int(x[2].rsplit(":", 1)[-1], 16) == 0:
                        out.add(int(x[1].rsplit(":", 1)[1], 16))
        except (OSError, ValueError, IndexError):
            continue
    return out


def gate_has(ports) -> bool:
    """Ворота без срока на всех этих портах стоят (по факту — в ядре, а не в памяти панели: её перезапуск их не снимает)."""
    try:
        p = run(["nsenter", "-t", "1", "-n", "--", "nft", "list", "set", "inet", GATE_TABLE, "ports"], check=False,
                timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if p.returncode != 0:
        return False
    m = re.search(r"elements\s*=\s*\{([^}]*)\}", p.stdout or "", re.S)
    els = [x.split() for x in (m.group(1).split(",") if m else [])]
    forever = {e[0] for e in els if e and "timeout" not in e and "expires" not in e}
    return all(str(x) in forever for x in ports)


def awg_switch_on_container(ready=None) -> str | None:
    """Включить вход AmneziaWG, выключенный выключателем (запись AWG_OFF): своему — прежняя политика перезапуска до запуска
    (у поставленного не панелью её ведёт app-autostart, как всегда), потом запуск. Свой ставит стража сам (start.sh): файл
    стража до запуска — настоящий (_open_guard, Щ4.08), поставленный не панелью — через ворота порта, как любой его запуск
    панелью (О1, У7). Ворота
    выключенного (без срока) снимает страж входа (Engine._guard_input — первый страж нового входа). ready — маршрутизатор
    до запуска (Ф1-01) → адреса связи. Запись уходит только после запуска: не вышло — следующий проход попробует снова. → имя или None
    (записи нет).

    Выключенному меняли порт, подсеть или маскировку (часть 1г; запись «last» — awg_off_note) — включение становится
    «перезапуском с новыми настройками»: новый порт (по факту — порта конфига нет среди портов контейнера в Docker)
    пересоздаёт остановленный контейнер (recreate_with_port: отметка смены порта, обрыв посреди — recover_renamed; ворота у
    поставленного не панелью), без него — обычный запуск; затем интерфейс должен подняться и продержаться (stays_up). Не
    поднялся — раздел [Interface] «последнего рабочего» обратно (клиенты — нынешние) и запуск с ним, в awg_switched —
    («back», имя): выключатель — «включён», сервер работает с прежними настройками."""
    rec = awg_off_load()
    if rec.get("mode") != "container" or not rec.get("name"):
        return None
    name = rec["name"]
    q = urllib.parse.quote(name)
    info = docker_get(f"/containers/{q}/json")
    if not info:
        if _renamed_by_mark(name):
            # пересоздание при включении оборвали после переименования (обрыв питания): прежний контейнер с прежним
            # конфигом вернёт recover_renamed (через RECOVER_AFTER после остановки) — запись до тех пор не убирать
            if recover_renamed() != name:
                return None
            info = docker_get(f"/containers/{q}/json")
        if not info:
            awg_off_drop()                              # контейнера больше нет: возвращать некому
            return None
    own = bool(rec.get("own"))
    pn, _, c = str(rec.get("policy") or "no").partition(":")

    def policy_back():
        cur = docker_get(f"/containers/{q}/json") or {}
        if own and (((cur.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no") != pn:
            docker_api("POST", f"/containers/{q}/update",
                       body={"RestartPolicy": {"Name": pn, **({"MaximumRetryCount": int(c)} if c else {})}})
    back = False
    if not (info.get("State") or {}).get("Running"):
        lay = ready() if ready is not None else None
        srv, cur, last = _off_confs(name, rec)
        if own:
            _open_guard(name, cur, lay)
        pending = cur is not None and last is not None and not cur.same_interface(last)
        bound = _bound_udp(info)
        if cur is not None and cur.port and bound and cur.port not in bound and \
                (last is not None and last.port in bound or len(bound) == 1):
            # новый порт: порт контейнера задаёт Docker при создании — пересоздать остановленный (то же содержимое)
            old_port = last.port if last is not None and last.port in bound else bound[0]
            prev = cur.with_interface(last) if pending else awgserver.parse(cur.render())
            if not pending:
                prev.set("ListenPort", str(old_port))   # порт сменили мимо панели: вернуть тот, что у контейнера
            try:
                recreate_with_port(name, srv.dir, srv.iface, old_port, cur.port, prev.render(), gate=not own)
                gate_open(ports=[old_port], always=True)    # ворота выключенного на прежнем порту: там больше никого
            except SysError as e:
                # прежний контейнер вернулся с прежним конфигом и запущен (recreate_with_port) — прежние настройки. Отметку
                # смены не записать (диск полон) — смены не было: контейнер не трогали, конфиг — прежний, а запустить его некому
                log.warning("AmneziaWG: on with the new port %s failed — the previous settings are back: %s", cur.port, e)
                back = True
                if not ((docker_get(f"/containers/{q}/json") or {}).get("State") or {}).get("Running"):
                    gate_need([] if own else _udp_ports(info))
                    docker_api("POST", f"/containers/{q}/start", timeout=40)
            policy_back()                           # новый (или вернувшийся) контейнер — с политикой «no» выключенного
        else:
            policy_back()
            ports = [] if own else _udp_ports(info)
            gate_need(ports)
            try:
                docker_api("POST", f"/containers/{q}/start", timeout=40)
            except SysError:                        # отказ; не ответил за срок — может запуститься и позже: закрыто
                gate_open(ports=ports)
                raise
            if pending and not _holds(lambda: _iface_in(name, srv.iface)):
                log.warning("AmneziaWG: did not come up with the new settings — the previous ones are back")
                prev = cur.with_interface(last)
                _put_off_conf(srv, prev.render())
                if own:
                    _open_guard(name, prev, lay)            # подсеть — прежняя
                gate_close(ports)
                docker_api("POST", f"/containers/{q}/restart?t=3", timeout=40)
                back = True
    else:
        policy_back()
    awg_off_drop()
    if back:
        awg_switched.append(("back", name))
    log.info("AmneziaWG: on — %s is started", name)
    return name


def _open_guard(name: str, sc: awgserver.ServerConf | None, lay: dict | None) -> None:
    """Своему входу, который сейчас запустят, — настоящий файл стража вместо закрытого, с которым он лежал выключенным (Щ4.08).
    С закрытым start.sh ставил «отказ всем» тогда же, когда проход — настоящего: опоздал — VPN не было ни у кого. Не вышло —
    остаётся закрытый: проход увидит его и поставит настоящего (Engine._guard_gone)."""
    from . import linkup
    net = sc.network if sc is not None else None
    d = routernet.input_dir(name) if lay and net else None
    if not d:
        return
    try:
        linkup.write_guard(d, str(net.network), lay, config.AWG_IFACE or "awg0")
    except OSError as e:
        log.warning("AmneziaWG: its guard before the start: %s", e)


def _off_confs(name: str, rec: dict) -> tuple[AwgOff | None, awgserver.ServerConf | None, awgserver.ServerConf | None]:
    """Выключенный вход перед включением: его файлы, конфиг на диске и «последний рабочий» (None — не было правок). Конфиг
    не нашёлся — (None, None, …): запуск как раньше, без проверки новых настроек."""
    try:
        srv = awg_off_container(name)
        text = srv.read_file(srv.conf_path)
    except (SysError, OSError) as e:
        log.warning("AmneziaWG: its config before the start: %s", e)
        return None, None, awg_off_last(rec)
    return srv, (awgserver.parse(text) if text else None), awg_off_last(rec)


def _put_off_conf(srv: Target, text: str) -> None:
    try:
        srv.write_file(srv.conf_path, text)
    except OSError as e:
        log.warning("AmneziaWG: the previous config could not be put back: %s", e)


def _bound_udp(info: dict) -> list[int]:
    """Порты UDP внутри контейнера, опубликованные Docker (ключи PortBindings «51820/udp»): сервер слушает ListenPort своего
    конфига, и только такой порт доходит до него снаружи."""
    out = set()
    for k in ((info.get("HostConfig") or {}).get("PortBindings") or {}):
        p, _, proto = str(k).partition("/")
        if proto == "udp" and p.isdigit() and 0 < int(p) < 65536:
            out.add(int(p))
    return sorted(out)


def _renamed_by_mark(name: str) -> bool:
    """Идущая (оборванная) смена порта переименовала этот контейнер (data/port-change.json: «<имя>-old-<время>»)."""
    m = _RENAMED.fullmatch(str(_port_mark_get().get("old") or ""))
    return bool(m) and m.group(1) == name


def _holds(check, secs: float | None = None, hold: float | None = None) -> bool:
    """Интерфейс сервера поднялся за secs и не пропал через hold: значения, которых AmneziaWG не принимает, валят его сразу
    или сразу после подъёма (S4 = 65535, Л4.08)."""
    end = time.monotonic() + (RESTART_UP_SECS if secs is None else secs)
    while not check():
        if time.monotonic() >= end:
            return False
        time.sleep(0.5)
    time.sleep(RESTART_HOLD if hold is None else hold)
    return check()


def awg_policy_back() -> dict:
    """Откат ниже 1.27.0 и удаление панели (С17): выключенному выключателем входу — прежняя политика перезапуска Docker (до его
    запуска): старая панель выключателя не знает, а без панели политику «no» не вернул бы никто — после перезагрузки VPN
    AmneziaWG не было бы. Запись не убирается (awg_off_drop — когда всё сделано). → запись (пустая — не выключали)."""
    rec = awg_off_load()
    if rec.get("mode") != "container" or not rec.get("name") or not rec.get("own"):
        return rec              # у контейнера, поставленного не панелью, политику ведёт app-autostart (вернёт удаление)
    q = urllib.parse.quote(rec["name"])
    info = docker_get(f"/containers/{q}/json")
    if info:
        pn, _, c = str(rec.get("policy") or "no").partition(":")
        if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != pn:
            docker_api("POST", f"/containers/{q}/update",
                       body={"RestartPolicy": {"Name": pn, **({"MaximumRetryCount": int(c)} if c else {})}})
    return rec


def awg_on_left() -> list[str]:
    """Удаление панели (этап 2.3, часть 1б): AmneziaWG, выключенный в панели, — снова включён: панели, у которой его включают,
    больше нет. Контейнер — прежняя политика и запуск (после dismantle: без стража, своим NAT, как до 1.27.0), служба на хосте —
    `systemctl enable --now` (после снятия правил панели). → строки для установщика (по-английски)."""
    done = [x for x in [awg_off_pending_back()] if x]     # правки, ждавшие включения, — прочь (часть 1г)
    rec = awg_off_load()
    try:
        if rec.get("mode") == "container" and rec.get("name"):
            awg_policy_back()
            q = urllib.parse.quote(rec["name"])
            info = docker_get(f"/containers/{q}/json")
            if info and not (info.get("State") or {}).get("Running"):
                docker_api("POST", f"/containers/{q}/start", timeout=40)
            if info:
                done.append(f"AmneziaWG container {rec['name']} started: it was off only in the panel")
        elif rec.get("mode") == "host":
            unit = rec.get("unit") or f"awg-quick@{config.AWG_IFACE or 'awg0'}"
            t = HostTarget(config.AWG_IFACE or "awg0")
            t.native(["systemctl", "enable", "--now", unit], timeout=60)
            # «enable --now» отвечает «готово» и про службу, которая не поднялась (Я13б.01): спросить её саму
            if t.native(["systemctl", "is-active", "--quiet", unit], check=False, timeout=20).returncode:
                raise SysError(f"{unit} did not start (journalctl -u {unit})")
            done.append(f"AmneziaWG server ({unit}) started: it was off only in the panel")
    except (SysError, OSError, subprocess.SubprocessError) as e:
        done.append(f"AmneziaWG was off in the panel and could not be started: {e}")
        return done
    awg_off_drop()
    return done


def _host_conf(t) -> awgserver.ServerConf | None:
    """Конфиг сервера на хосте (правила его PostUp — unit_off); не прочитался — None."""
    try:
        return awgserver.parse(t.read_file(t.conf_path) or "")
    except Exception:  # noqa: BLE001
        return None


def awg_switch_off_host(t: "HostTarget") -> bool:
    """Выключить сервер AmneziaWG на хосте (С7): запись — первой, потом `systemctl disable --now` (PostDown убирает его NAT); systemd
    не остановил за срок — сервер снимает сама панель (unit_off). Запущенный руками — снова. → True — остановили сейчас."""
    if awg_off_load().get("mode") != "host":
        awg_off_save({"mode": "host", "unit": t.unit, "at": time.time()})
    unit = t.unit
    active = (t.native(["systemctl", "is-active", unit], check=False).stdout or "").strip()
    enabled = (t.native(["systemctl", "is-enabled", unit], check=False).stdout or "").strip()
    was = t.is_up()
    # «deactivating» без интерфейса — доделывает свой PostDown (или висит): сервера уже нет, останавливать второй раз нечего
    if active in ("inactive", "failed", "unknown", "deactivating", "") and enabled != "enabled" and not was:
        return False
    ok = unit_off(t.native, unit, t.iface, _host_conf(t), quick="awg-quick")
    log.info("AmneziaWG: off — %s is stopped and doesn't start by itself", unit)
    # systemd отказал, а интерфейса и не было, — «остановили» не говорить каждый проход
    return active in ("active", "activating", "reloading") and (ok or was)


def awg_switch_on_host(t: "HostTarget") -> bool:
    """Включить сервер AmneziaWG на хосте: `systemctl enable --now` — звать только после правил панели с его интерфейсом
    (Engine._awg_host_up). Выключенному меняли порт, подсеть или маскировку (часть 1г) — это «перезапуск с новыми
    настройками»: служба поднялась и держится (stays_up) — новый порт в ufw; нет — служба стоп (PostDown — с новым конфигом:
    NAT новой подсети уходит), раздел [Interface] «последнего рабочего» обратно (клиенты — нынешние), запуск с ним, в
    awg_switched — («back», служба). DNS на сервере и посредник слушают адрес из конфига ещё до службы (часть 1в: IP_FREEBIND)
    — после возврата следующий проход возьмёт прежний адрес. Без правок — тоже «включён», только когда поднялся и слушает свой
    порт (Ч2а3.04: порт занят — amneziawg-go поднимался на чужом или падал, а панель уже написала «включён»); нет — служба
    остановлена, запись остаётся, следующая попытка — начисто. → True — запущен."""
    rec = awg_off_load()
    last = awg_off_last(rec)
    text = t.read_file(t.conf_path)
    cur = awgserver.parse(text) if text else None
    unit_ready(t.native, t.unit, t.iface, cur)
    if cur is None or last is None or cur.same_interface(last):
        why = None
        try:
            t.native(["systemctl", "enable", "--now", t.unit], timeout=60)
            up = t.stays_up(secs=5)
        except (SysError, OSError, subprocess.SubprocessError) as e:
            up, why = False, e
        if not up:
            t.native(["systemctl", "stop", "--no-block", t.unit], check=False, timeout=10)
            if cur is not None and cur.port in udp_held():
                raise SysError(Msg("srv.port_busy", port=cur.port)) from None
            raise why or SysError(Msg("sys.unit_not_up", unit=t.unit))
        awg_off_drop()
        log.info("AmneziaWG: on — %s is started", t.unit)
        return True
    try:
        t.native(["systemctl", "enable", "--now", t.unit], timeout=60)
        up = t.stays_up()
    except (SysError, OSError, subprocess.SubprocessError) as e:
        # awg-quick up не принял значение сразу — отказ systemd, а не «поднялся и упал» (Т9): тоже возврат
        log.warning("AmneziaWG: %s with the new settings: %s", t.unit, e)
        up = False
    if up:
        if cur.port != last.port:
            open_firewall_udp(t, cur.port)      # только после удачного запуска (Л10.06)
        awg_off_drop()
        log.info("AmneziaWG: on — %s is started with the new settings", t.unit)
        return True
    log.warning("AmneziaWG: %s did not come up with the new settings — the previous ones are back", t.unit)
    t.native(["systemctl", "stop", t.unit], check=False, timeout=60)
    t.write_file(t.conf_path, cur.with_interface(last).render())
    if cur.port != last.port:
        open_firewall_udp(t, last.port)         # сервер, переехавший из контейнера выключенным: ufw о прежнем порте не знал
    t.native(["systemctl", "enable", "--now", t.unit], timeout=60)
    awg_off_drop()
    awg_switched.append(("back", t.unit))
    return True


class RouterTarget(Target):
    """Режим контейнера с 1.27.0: сеть маршрутизации — контейнер config.ROUTER_NAME (routernet.py). Правила, выходы, DNS
    на сервере, посредник, очереди, учёт, сети исходящих адресов ставятся в его сеть (ns, как раньше в контейнер
    AmneziaWG); сервер — вход (server): клиенты, конфиг, перезапуск, смена порта. iface — интерфейс связи: всё, что
    приходит с него, — трафик клиентов (маршрутизатор пропускает с него только подсети клиентов, nftgen.link_guard).
    key — маршрутизатора: перезапуск входа — не новая сеть правил (у входа — свой ключ, server.key)."""
    kind = "router"

    def __init__(self, name: str, pid: int, iface: str, started: str, server: Target, link: dict):
        super().__init__(name, pid, iface, f"{routernet.ROUTER_DIR}/router", started)
        self._server = server
        self.link = link                 # routernet.layout + вид сети
        # контейнера AmneziaWG и его файлов нет (или он не запускается, Ш3.10, и файлов не прочитать) — не «не прочитался»:
        # маршрутизатор с WireGuard и SOCKS5 работает (Ч2а2.01)
        self.exists = server.exists or bool(getattr(server, "missing", False)) or getattr(server, "down", None) is not None
        self.link_refused = None         # почему Docker не подключил вход AmneziaWG к связи (router_target, Я1б.09)
        # вход WireGuard (этап 2.2; Engine._sync_wg_input): wg — работающий контейнер (WgTarget) или None; wg_net — подсеть его
        # клиентов из конфига на диске, пока WireGuard включён, — и когда контейнер перезапускается: правила маршрутизатора
        # не пересобираются из-за его перезапуска (со списком России это секунды на 1 vCPU); wg_files — его файлы на диске
        # хоста (WgFiles), пока wg_net известна: список его клиентов — оттуда при любом состоянии контейнера
        self.wg: Target | None = None
        self.wg_net: str | None = None
        self.wg_files: Target | None = None
        # вход SOCKS5 (этап 2.4, часть 3б; Engine._sync_socks_input): тем же видом — работающий (SocksTarget), подсеть
        # пользователей из файла на диске, пока он включён, и его файлы (SocksFiles)
        self.socks: Target | None = None
        self.socks_net: str | None = None
        self.socks_files: Target | None = None
        self.off: dict[str, Target] = {}        # выключенные WireGuard и SOCKS5 — их файлы (Engine._off_server; этап 3.2, часть 4)

    @property
    def server(self) -> Target:
        return self._server

    def native(self, cmd, **kw):
        return run(["nsenter", "-t", str(self.pid), "-m", "-n", "--"] + cmd, **kw)

    def client_net(self) -> str | None:
        """Подсеть клиентов сервера (Address его конфига) — маршрут к ней через адрес входа."""
        return awgserver.network_of(self._server.read_file(self._server.conf_path) or "")


def input_nets(t) -> list[tuple[str, str]]:
    """Подсети клиентов всех входов маршрутизатора и адрес входа в связи: [(подсеть, адрес)] — AmneziaWG, затем WireGuard
    (этап 2.2). Подсеть не прочиталась — её нет в списке (не «ни одной»: решают места, которые зовут это). Выключенного
    AmneziaWG (этап 2.3, часть 1б) нет: его клиентов маршрутизатор не пропускает никуда — и запущенного руками до следующего
    прохода, как выключенный WireGuard (t.wg_net — None)."""
    out = []
    try:
        net = None if awg_is_off(t) else t.client_net()
    except Exception:  # noqa: BLE001
        net = None
    if net:
        out.append((net, t.link["awg"]))
    wn = getattr(t, "wg_net", None)
    if wn:
        out.append((wn, t.link["wg"]))
    sn = getattr(t, "socks_net", None)
    if isinstance(sn, str) and sn:
        out.append((sn, t.link["socks"]))             # вход SOCKS5 (этап 2.4, часть 3б)
    return out


def server_of(t, proto: str = "awg"):
    """Сервер протокола: AmneziaWG — Target.server (у подделок тестов без него — сама цель: DEVELOPMENT.md, «Moving code»);
    WireGuard — вход WireGuard маршрутизатора или служба WireGuard на хосте (этап 2.2), SOCKS5 — работающий вход SOCKS5
    (этап 2.4, часть 3б); не работает — None."""
    if proto in ("wg", "socks"):
        w = getattr(t, proto, None) if isinstance(t, Target) else None
        return w if isinstance(w, Target) else None
    s = t.server if isinstance(t, Target) else None
    return s if isinstance(s, Target) else t



def client_ifaces(t) -> list[str]:
    """Интерфейсы, с которых приходят клиенты, в сети правил цели: у маршрутизатора — его связь, у сервера на хосте — его
    интерфейс и, пока WireGuard включён (подсеть его клиентов известна), интерфейс сервера WireGuard (этап 2.2, часть 3):
    правила панели (nftgen), учёт, IPv6, входящие к DNS и посреднику — на оба. Режим хоста, AmneziaWG выключен (этап 2.3,
    часть 1б) — его интерфейса нет в списке (он в closed_ifaces); выключены оба — правила всё равно об awg0 (набору нужен
    интерфейс клиентов), и он закрыт первой строкой пересылки."""
    host = getattr(t, "kind", None) == "host"
    names = [] if host and awg_is_off(t) else [t.iface]
    if host and isinstance(getattr(t, "wg_net", None), str) and config.WG_IFACE not in names:
        names.append(config.WG_IFACE)
    # вход SOCKS5 в режиме хоста (этап 2.4, часть 3в2): конец его «кабеля» на хосте — пока вход включён (подсеть известна с
    # диска) — и до того, как кабель положен: правила с ним стоят раньше кабеля, как у службы WireGuard
    if host and isinstance(getattr(t, "socks_net", None), str) and t.socks_net and config.SOCKS_IFACE not in names:
        names.append(config.SOCKS_IFACE)
    return names or [t.iface]


def client_groups(t, strict: bool = False) -> list[tuple[str, str, str]]:
    """Клиенты цели по протоколам — как их отличить в правилах: [(протокол, "net" | "iface", подсеть или интерфейс)]. В
    маршрутизаторе все клиенты приходят по связи, протокол — подсеть (input_nets); на хосте — интерфейс сервера. Для
    того, что у каждого протокола своё (С10: «видят контейнеры Docker»; С12: очереди скорости). Протокол без клиентов сейчас
    (WireGuard выключен) — не в списке. strict — подсеть AmneziaWG в маршрутизаторе не прочиталась: ошибка, а не «нет его»
    (очереди скорости тогда остаются как стоят: «не прочитался» — не «пусто», подводный камень 24)."""
    if getattr(t, "kind", None) == "router":
        out = []
        try:
            net = None if awg_is_off(t) else t.client_net()
        except Exception:  # noqa: BLE001
            if strict:
                raise
            net = None
        if net:
            out.append(("awg", "net", net))
        if getattr(t, "wg_net", None):
            out.append(("wg", "net", t.wg_net))
        if isinstance(getattr(t, "socks_net", None), str) and t.socks_net:
            out.append(("socks", "net", t.socks_net))   # вход SOCKS5 (этап 2.4, часть 3б): протокол — подсеть
        return out
    if not isinstance(getattr(t, "iface", None), str):
        return []                       # цели нет (подделки тестов, демо до первого прохода)
    out = [] if awg_is_off(t) else [("awg", "iface", t.iface)]
    ifs = client_ifaces(t)
    if config.WG_IFACE in ifs and config.WG_IFACE != t.iface:
        out.append(("wg", "iface", config.WG_IFACE))
    if config.SOCKS_IFACE in ifs and config.SOCKS_IFACE != t.iface:
        out.append(("socks", "iface", config.SOCKS_IFACE))     # вход SOCKS5 на хосте — его кабель (этап 2.4, часть 3в2)
    return out


def closed_ifaces(t) -> list[str]:
    """Интерфейсы серверов на хосте, пока они не клиентские: WireGuard выключен или конфига нет, AmneziaWG выключен (этап
    2.3, часть 1б) — с них ничего не пересылается: запущенный руками до следующего прохода сервер не пускает клиентов мимо
    правил (С7). И кабель входа SOCKS5, чья подсеть не прочиталась (Ч6.01)."""
    if getattr(t, "kind", None) != "host":
        return []
    out = [t.iface] if awg_is_off(t) else []
    mine = client_ifaces(t)
    if config.WG_IFACE not in mine:
        out.append(config.WG_IFACE)
    # вход SOCKS5: кабель к хосту лежит, а подсеть его пользователей в этот проход не известна (папка установки не нашлась,
    # испорченный socks.conf) — закрыт: пересылку и NAT его подсети панель поставила раньше, и без строк о нём пользователи шли
    # прямо с сервера мимо выходов и «Блокировать» (Ч6.01). Кабеля нет (вход выключен) — и закрывать нечего
    if config.SOCKS_IFACE not in mine and os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}"):
        out.append(config.SOCKS_IFACE)
    return out


class WgTarget(ContainerTarget):
    """Вход обычного WireGuard (1.27.0, этап 2.2): контейнер config.WG_NAME из образа сервера, его создаёт и ведёт панель
    (wginput.py), start.sh ставит стража до сервера. Сервер — WireGuard ядра (wg); где ядро его не умеет — awg-quick на
    модуле AmneziaWG или amneziawg-go без маскировки (awg): чем настраивать, панель узнаёт по виду интерфейса."""
    proto = "wg"

    @property
    def awg_bin(self) -> str:
        if getattr(self, "_bin_key", None) != self.key:
            p = self.ns(["ip", "-d", "-j", "link", "show", self.iface], check=False)
            kind = ""
            try:
                kind = ((json.loads(p.stdout or "[]") or [{}])[0].get("linkinfo") or {}).get("info_kind") or ""
            except (ValueError, TypeError, AttributeError, IndexError):
                pass
            if not kind:
                return "wg"                 # интерфейса ещё нет — не запоминать
            self._bin, self._bin_key = ("wg" if kind == "wireguard" else "awg"), self.key
        return self._bin

    def change_port(self, old_port: int, new_port: int, old_conf: str | None) -> None:
        from . import wginput
        wginput.recreate(self.name)

    def psk_for_new_client(self) -> str:
        return local_awg(["genpsk"])


# ============================================================= поиск цели
def _container_target(name: str, again: int = 2) -> ContainerTarget:
    info = docker_get(f"/containers/{urllib.parse.quote(name)}/json")
    if not info:
        raise SysError(Msg("sys.container_missing", name=name))
    st = info.get("State", {})
    if not st.get("Running") or not st.get("Pid"):
        raise SysError(Msg("sys.container_stopped", name=name))
    pid = int(st["Pid"])
    root = f"/proc/{pid}/root"
    # процесс умер между ответом Docker и этим взглядом (контейнер перезапускают): спросить снова. «Папки нет» значило «сервера нет», и
    # выходы вставали у клиентов всех трёх серверов (Я1б.07)
    died = lambda: again and not os.path.isdir(root + "/")  # noqa: E731
    if not os.path.isdir(root + config.AWG_DIR):
        if died():
            return _container_target(name, again - 1)
        raise SysError(Msg("sys.no_awg_dir", name=name, dir=config.AWG_DIR))
    if config.AWG_IFACE:
        iface = config.AWG_IFACE
        conf = f"{config.AWG_DIR}/{iface}.conf"
    else:
        confs = sorted(glob.glob(root + config.AWG_DIR + "/*.conf"),
                       key=lambda p: (not p.endswith("/awg0.conf"), p))
        if not confs:
            if died():
                return _container_target(name, again - 1)
            raise SysError(Msg("sys.no_conf", name=name, dir=config.AWG_DIR))
        conf = confs[0][len(root):]
        iface = os.path.basename(conf)[:-5]
    return ContainerTarget(name, pid, iface, conf, st.get("StartedAt", ""))


def target_again(srv: ContainerTarget) -> ContainerTarget | None:
    """Процесса контейнера сервера уже нет (gone), а проход этого ещё не видел: сменили порт или подсеть — контейнер сделан
    заново, выключили — остановлен, перезапустили — новый процесс. → тот же сервер с нынешним процессом; None — не работает.
    Только вопрос к Docker: искать цель (discover) здесь нельзя — он сам запускает контейнеры и ставит ворота, это работа
    прохода (Ч2б2.16, Ч2а3.05)."""
    st = (docker_get(f"/containers/{urllib.parse.quote(srv.name)}/json") or {}).get("State") or {}
    if not st.get("Running") or not st.get("Pid"):
        return None
    now = copy.copy(srv)
    now.pid, now.started = int(st["Pid"]), st.get("StartedAt", "")
    return None if now.gone() else now


# ------------------------------------------------- смена порта контейнера
PORT_IMAGE = "awg-router-port"       # образы, снятые с контейнера без папки сервера на диске хоста (AmneziaVPN)
PORT_UP_SECS = 15                    # сколько ждать интерфейс сервера в новом контейнере
RESTART_UP_SECS = 20                 # после перезапуска с новыми настройками — сколько ждать интерфейс (stays_up)
RESTART_HOLD = 2                     # и сколько он должен продержаться


def recreate_body(info: dict, image: str, old_port: int, new_port: int) -> dict:
    """Тело POST /containers/create: тот же контейнер (настройки из docker inspect), порт old_port/udp
    заменён на new_port. Сети, кроме первой, подключаются после создания (extra_networks)."""
    cfg = dict(info.get("Config") or {})
    host = dict(info.get("HostConfig") or {})
    short = str(info.get("Id") or "")[:12]
    if short and cfg.get("Hostname") == short:          # имя машины по Id — у нового контейнера своё
        cfg.pop("Hostname", None)
    cfg["Image"] = image
    old_key, new_key = f"{old_port}/udp", f"{new_port}/udp"
    exposed = {k: v for k, v in (cfg.get("ExposedPorts") or {}).items() if k != old_key}
    exposed[new_key] = {}
    cfg["ExposedPorts"] = exposed
    binds = {}
    for k, v in (host.get("PortBindings") or {}).items():
        if k == old_key:
            binds[new_key] = [{**b, "HostPort": str(new_port)} for b in (v or [{}])]
        else:
            binds[k] = v
    if new_key not in binds:
        binds[new_key] = [{"HostIp": "", "HostPort": str(new_port)}]
    host["PortBindings"] = binds
    # безымянные тома (VOLUME образа) не записаны в Binds: без них новый контейнер получил бы пустые
    vols = list(host.get("Binds") or [])
    taken = {b.split(":")[1] for b in vols if b.count(":") >= 1} | {m.get("Target") for m in host.get("Mounts") or []}
    for m in info.get("Mounts") or []:
        if m.get("Type") == "volume" and m.get("Name") and m.get("Destination") not in taken:
            vols.append(f"{m['Name']}:{m['Destination']}")
    if vols:
        host["Binds"] = vols
    cfg["HostConfig"] = host
    nets = ((info.get("NetworkSettings") or {}).get("Networks") or {})
    first = host.get("NetworkMode")
    if first in nets:
        cfg["NetworkingConfig"] = {"EndpointsConfig": {first: _endpoint(nets[first], short)}}
    return cfg


def extra_networks(info: dict) -> dict:
    """Сети контейнера, кроме основной (NetworkMode): старый Docker создаёт контейнер только с одной."""
    nets = ((info.get("NetworkSettings") or {}).get("Networks") or {})
    first = (info.get("HostConfig") or {}).get("NetworkMode")
    short = str(info.get("Id") or "")[:12]
    return {n: _endpoint(ep, short) for n, ep in nets.items() if n != first}


def _endpoint(ep: dict, short: str) -> dict:
    out = {}
    if ep.get("IPAMConfig"):
        out["IPAMConfig"] = ep["IPAMConfig"]
    aliases = [a for a in (ep.get("Aliases") or []) if a != short]
    if aliases:
        out["Aliases"] = aliases
    if isinstance(ep.get("GwPriority"), int) and ep["GwPriority"]:
        # сеть адреса подключена с GwPriority −1000: без него после смены порта маршрут по умолчанию контейнера мог
        # уйти в неё — весь «Напрямую» с дополнительного адреса (П42 полной проверки 1.25.0)
        out["GwPriority"] = ep["GwPriority"]
    return out


def _tar(files: list[tuple[str, str, int]]) -> bytes:
    """Архив из [(имя, текст, права)] — тело `PUT /containers/<имя>/archive`."""
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, text, mode in files:
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, int(time.time())
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _tar_one(name: str, text: str, mode: int = 0o600) -> bytes:
    return _tar([(name, text, mode)])


def recreate_with_port(name: str, conf_dir: str, iface: str, old_port: int, new_port: int,
                       old_conf: str | None, gate: bool = False) -> None:
    """Пересоздаёт контейнер сервера с новым портом UDP, сохраняя всё содержимое: ключи, клиентов,
    clientsTable приложения AmneziaVPN. Папка сервера на диске хоста (свой контейнер панели) переходит в
    новый контейнер как есть; иначе с остановленного контейнера снимается образ (docker commit). Прежний
    контейнер удаляется, только когда в новом поднялся интерфейс; иначе он возвращается с прежним конфигом
    (old_conf) и ошибкой srv.port_failed. gate — контейнер сам правил панели не ставит: и новый, и вернувшийся прежний
    запускаются через ворота порта (ContainerTarget._docker, У7)."""
    q = urllib.parse.quote
    info = docker_get(f"/containers/{q(name)}/json")
    if not info:
        raise SysError(Msg("sys.container_missing", name=name))
    policy = (info.get("HostConfig") or {}).get("RestartPolicy") or {"Name": "always"}
    on_disk = any(m.get("Destination") == conf_dir for m in info.get("Mounts") or [])
    old = f"{name}-old-{_stamp()}"
    renamed, made = False, None
    # конфиг с новым портом уже записан: оборвись смена посреди — recover_renamed вернёт прежнему контейнеру и его конфиг.
    # Отметку записать нельзя (диск полон) — смены нет (Л0.01): обрыв без неё оставлял сервер выключенным навсегда;
    # контейнер не трогали, ему — прежний конфиг
    err = _port_mark({"old": old, "dir": conf_dir, "iface": iface, "conf": old_conf, "id": info.get("Id"),
                      "policy": policy})
    if err:
        if old_conf is not None:
            _quiet("PUT", f"/containers/{q(name)}/archive?path={q(conf_dir)}",
                   body=_tar_one(f"{iface}.conf", old_conf), timeout=30)
        raise SysError(Msg("srv.port_mark", error=err[:200]))
    was = _udp_ports(info) if gate else []
    if gate_close(was) is False:
        # ворота нынешнего порта — раньше первой остановки: не закрылись — смены нет, контейнер не трогали (Я1б.12); закрылись —
        # и вернуться прежнему контейнеру есть куда: возврат ниже запускает его, даже если nft тогда уже не ответит
        if old_conf is not None:
            _quiet("PUT", f"/containers/{q(name)}/archive?path={q(conf_dir)}",
                   body=_tar_one(f"{iface}.conf", old_conf), timeout=30)
        _port_mark(None)
        raise SysError(Msg("sys.gate_failed", error=_gate.get("why") or ""))
    try:
        docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": {"Name": "no"}})
        _docker_stop(name)                      # освобождает порт; выключенный (часть 1г) уже стоит — не ошибка
        docker_api("POST", f"/containers/{q(name)}/rename?name={q(old)}")
        renamed = True
        image = info.get("Image")
        if not on_disk:
            tag = _stamp()
            docker_api("POST", f"/commit?container={q(old)}&repo={PORT_IMAGE}&tag={tag}&pause=false", timeout=120)
            image = f"{PORT_IMAGE}:{tag}"
        made = (docker_api("POST", f"/containers/create?name={q(name)}",
                           body=recreate_body(info, image, old_port, new_port)) or {}).get("Id")
        for net, ep in extra_networks(info).items():
            docker_api("POST", f"/networks/{q(net)}/connect", body={"Container": made, "EndpointConfig": ep})
        new = _udp_ports(docker_get(f"/containers/{q(name)}/json") or {}) if gate else []
        gate_need(new)
        docker_api("POST", f"/containers/{q(name)}/start", timeout=40)
        if not _wait_iface(name, iface):
            raise SysError(f"{iface} did not come up in {PORT_UP_SECS} s")
    except Exception as e:
        log.warning("new port %s for %s: %s — the old container comes back", new_port, name, e)
        # каждый шаг возврата — даже если прошлый не удался: прежний контейнер должен запуститься
        cur = old if renamed else name
        if made:
            _quiet("DELETE", f"/containers/{made}?force=1", timeout=40)
        if old_conf is not None:
            _quiet("PUT", f"/containers/{q(cur)}/archive?path={q(conf_dir)}",
                   body=_tar_one(f"{iface}.conf", old_conf), timeout=30)
        if renamed:
            _quiet("POST", f"/containers/{q(old)}/rename?name={q(name)}")
        _quiet("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": policy})
        gate_close(was)
        _quiet("POST", f"/containers/{q(name)}/restart?t=3", timeout=40)
        _port_mark(None)
        raise SysError(f"new port {new_port}: {e}") from None
    _port_mark(None)
    _quiet("DELETE", f"/containers/{q(old)}?force=1", timeout=40)
    gate_open(ports=[p for p in was if p not in new])       # прежний порт больше ничей: занять его может любая программа (Ч6.24)
    prev = (info.get("Config") or {}).get("Image") or ""
    if not on_disk and prev.startswith(PORT_IMAGE + ":"):
        _quiet("DELETE", f"/images/{q(prev)}", timeout=40)   # образ прошлой смены порта больше не нужен


def _docker_stop(name: str) -> None:
    """Остановить контейнер; уже остановлен (Docker отвечает HTTP 304) — не ошибка: пересоздание с новым портом выключенного
    AmneziaWG при включении (этап 2.3, часть 1г) — остановленного контейнера."""
    try:
        docker_api("POST", f"/containers/{urllib.parse.quote(name)}/stop?t=3", timeout=40)
    except SysError as e:
        if "HTTP 304" not in str(e):
            raise


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _port_mark_path() -> str:
    return os.path.join(config.DATA_DIR, "port-change.json")


def _port_mark(mark: dict | None) -> str | None:
    """Идущая смена порта контейнера (data/port-change.json): имя прежнего контейнера и его конфиг (в нём ключ сервера —
    как и state.json, только для root). None — смена закончилась. Не записалась — текст ошибки."""
    p = _port_mark_path()
    try:
        if mark is None:
            if os.path.exists(p):
                os.remove(p)
            return None
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(mark, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".tmp", p)
        _fsync_dir(p)
        return None
    except OSError as e:
        log.warning("port change mark: %s", e)
        return str(e)


def _port_mark_done(name: str) -> None:
    """Контейнер сервера с обычным именем работает — смена его порта закончилась (или панель упала уже после неё):
    отметка больше не нужна. Иначе, пропади он потом, recover_renamed вернул бы давний «-old-» со старым конфигом —
    а у своего контейнера папка сервера общая, и в неё лёг бы прежний список клиентов.
    Но работать может и прежний контейнер, если смену оборвали сразу после «без автозапуска», до остановки (Л4.07): в нём
    уже конфиг с новым портом, а Docker открывает прежний — панель выдавала бы конфиги, которые не подключаются, а после
    перезагрузки сервер не поднимался. Такому — прежний конфиг и автозапуск (`_undo_cut`), отметка — только потом."""
    mark = _port_mark_get()
    m = _RENAMED.fullmatch(str(mark.get("old") or ""))
    # перенос контейнера приложения кончается своим контейнером, как бы ни назывался прежний (amnezia-awg)
    if not m or m.group(1) != name and not ("-app-" in mark["old"] and name == "amnezia-awg2"):
        return
    from . import selfupdate          # selfupdate импортирует system: здесь — при вызове
    if selfupdate.installer_running():
        return                        # установщик сам меняет контейнер (refresh_own_server): отметка — его
    try:
        info = docker_get(f"/containers/{urllib.parse.quote(name)}/json") or {}
    except (SysError, OSError):
        return                        # не знаем, что с контейнером, — отметку не трогаем
    if _cut_before_stop(name, info, mark):
        _undo_cut(name, mark)
        return
    if m.group(1) != name:
        app_autostart_forget(m.group(1))          # контейнера с прежним именем больше нет: его строку убирает конец переноса, а он оборвался
    _port_mark(None)


def _cut_before_stop(name: str, info: dict, mark: dict) -> bool:
    """Работает тот же контейнер, что был до смены (её оборвали до остановки)? Отметка панели знает его Id; у отметки
    установщика (и панели до 1.26.0) Id нет — тогда по выключенному автозапуску, если его не выключила сама панель
    контейнеру приложения (app-autostart.json, Л10.01)."""
    if mark.get("id"):
        return info.get("Id") == mark["id"]
    pol = ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name")
    return pol == "no" and name not in _app_saved()


def _undo_cut(name: str, mark: dict) -> None:
    """Смена прервалась до остановки: интерфейс так и работает на прежнем порту — вернуть прежний конфиг (если он
    менялся) и автозапуск; перезапуск не нужен. Не вышло — отметка остаётся до следующего прохода."""
    q = urllib.parse.quote
    pol = mark.get("policy") if isinstance(mark.get("policy"), dict) and mark["policy"].get("Name") \
        else {"Name": "always"}
    try:
        if isinstance(mark.get("conf"), str) and mark.get("dir") and mark.get("iface"):
            docker_api("PUT", f"/containers/{q(name)}/archive?path={q(mark['dir'])}",
                       body=_tar_one(f"{mark['iface']}.conf", mark["conf"]), timeout=30)
        docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": pol})
    except (SysError, OSError) as e:
        log.warning("container %s: an interrupted port change could not be undone: %s", name, e)
        return
    log.warning("container %s: a port change was cut off before the stop — the previous config and the restart "
                "policy are back", name)
    _port_mark(None)
    undone.append(name)


def _port_mark_get() -> dict:
    try:
        with open(_port_mark_path()) as f:
            m = json.load(f)
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def _quiet(method: str, path: str, **kw) -> None:
    try:
        docker_api(method, path, **kw)
    except (SysError, OSError) as e:
        log.warning("%s %s: %s", method, path, e)


def _wait_iface(name: str, iface: str) -> bool:
    """Интерфейс в новом контейнере поднялся за PORT_UP_SECS и не пропал через RESTART_HOLD (как stays_up: смена порта вместе
    с маскировкой, которую AmneziaWG не принимает, — у выключенного это одно включение, часть 1г)."""
    end = time.monotonic() + PORT_UP_SECS
    while time.monotonic() < end:
        time.sleep(1)
        if _iface_in(name, iface):
            time.sleep(RESTART_HOLD)
            return _iface_in(name, iface)
    return False


def _iface_in(name: str, iface: str) -> bool:
    """Есть ли интерфейс в сети контейнера сейчас (PID — заново: после перезапуска он другой)."""
    try:
        pid = int(((docker_get(f"/containers/{urllib.parse.quote(name)}/json") or {}).get("State") or {})
                  .get("Pid") or 0)
        return bool(pid) and run(["nsenter", "-t", str(pid), "-n", "--", "ip", "link", "show", iface],
                                 check=False, timeout=5).returncode == 0
    except (SysError, OSError, subprocess.SubprocessError):
        return False


# Смена порта (`<имя>-old-<время>`, recreate_with_port) и обновление своего контейнера установщиком
# (`<имя>-prev-<время>`, refresh_own_server) на секунды выключают сервер, отключают ему автозапуск и переименовывают.
# Прервались посреди (панель упала, VPS выключился, оборвался SSH) — VPN не работал бы, пока контейнер не вернут
# руками. Возврат — только если контейнера с обычным именем нет, установщик не работает и прежний остановлен дольше
# RECOVER_AFTER (идущую замену так не спутать с прерванной). Так же — контейнер приложения, который перенос его сервера в
# свой контейнер (установщик, move_app; этап 2.3, часть 5а) оставил переименованным (`<имя>-app-<время>`), а своего под
# обычным именем нет: перенос оборвался между переименованием и созданием своего — назад, как при неудаче переноса (стенд
# части 5б: без этого VPN не было до повторного запуска команды). Оборван ли — говорит та же отметка port-change.json, а не
# имя: удавшийся перенос оставляет его тоже, навсегда, и это сервер того дня — со старыми клиентами и без новых. Панель поднимала
# его, стоило своему контейнеру остановиться (прежнее имя — amnezia-awg) или пропасть (Я13а.14).
RECOVER_AFTER = 60
_RENAMED = re.compile(r"(amnezia-awg2?)-(?:old|prev|app)-\d{8}-\d{6}")
# отложены нарочно, сервером им уже не быть (awg_gone); «-next-» — новый контейнер выключенного, которому обновление не успело дать имя
_ASIDE = re.compile(r"amnezia-awg2?-(?:old|empty|moved|next|app)-\d{8}-\d{6}")
recovered: list[str] = []          # что вернули (движок пишет это в журнал событий)
undone: list[str] = []             # кому вернули прежний конфиг после смены порта, оборванной до остановки (Л4.07)


def _docker_time(s) -> float:
    """Время Docker («2026-11-19T04:58:02.123456789Z», UTC) → секунды; пусто или непонятно — 0 (давно)."""
    import calendar
    try:
        return float(calendar.timegm(time.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, OverflowError):
        return 0.0


def _just(s) -> bool:
    """По времени Docker — меньше RECOVER_AFTER назад: дело может ещё идти. «Ещё не наступило» — часы с тех пор перевели назад, ждать нечего:
    отложенный сервер стоял, пока часы не догонят (Я8б.12)."""
    return 0 <= time.time() - _docker_time(s) < RECOVER_AFTER


_MOVED = re.compile(r"amnezia-awg2?-moved-\d{8}-\d{6}")


def _cut_move_name() -> str | None:
    """Перенос «контейнер → хост» (install.sh, move_server) начат и не закончен: контейнер, который он откладывает. Имя — во
    второй строке data/mode-from: она пишется до первого изменения, а файл уходит, когда запущена новая панель."""
    try:
        with open(os.path.join(config.DATA_DIR, "mode-from")) as f:
            line = (f.read().split("\n") + [""])[1]
    except OSError:
        return None
    m = re.fullmatch(r"(amnezia-awg2?) [a-z-]+", line)
    return m.group(1) if m else None


def _served_by_host() -> bool:
    """Сервер AmneziaWG уже на хосте: служба включена (или выключатель панели записан о хосте) — граница та же, что у установщика
    (recover_move): до включённой службы там может не быть ни правил «до панели», ни имён клиентов. Не узнать — «на хосте»:
    вернуть контейнер рядом с работающим сервером хуже, чем подождать установщика."""
    if awg_off_load().get("mode") == "host":
        return True
    t = HostTarget(config.AWG_IFACE or "awg0")
    if not t.exists:
        return False
    try:
        return t.native(["systemctl", "is-enabled", "--quiet", t.unit], check=False, timeout=20).returncode == 0
    except (SysError, OSError, subprocess.SubprocessError) as e:
        log.warning("is the AmneziaWG server on the host in service: %s", e)
        return True


def recover_renamed(start: bool = True) -> str | None:
    """Контейнер сервера, оставшийся переименованным после прерванной смены порта или обновления: вернуть ему
    имя и автозапуск и запустить. Смена порта, прерванная ещё до переименования, оставляет контейнер с обычным
    именем выключенным и без автозапуска — его тоже. Так же — перенос сервера на хост, оборванный выключением (Ч4б.02):
    контейнер остановлен или уже отложен («-moved-»), а сервера на хосте нет. start=False — AmneziaWG выключен в панели:
    отложенному переносом или обновлением («-prev-»: выключенный установщик тоже делает заново из нового образа, Ч6.26) —
    только имя (сервер тогда снова «выключен», а не «контейнера нет»). → имя или None."""
    if config.AWG_MODE != "container" or config.AWG_CONTAINER:
        return None
    try:
        cs = docker_get("/containers/json?all=1") or []
    except (SysError, OSError):
        return None
    names = {n.lstrip("/") for c in cs for n in c.get("Names", [])}
    from . import selfupdate          # selfupdate импортирует system: здесь — при вызове
    if selfupdate.installer_running():
        return None                                  # установщик сам вернёт прежний контейнер, если надо
    # «-old-» — только тот, что оставила прерванная смена порта панели (port-change.json): такой же оставляет и
    # установщик, ставя новый сервер вместо неисправного, — нарочно, его не возвращаем
    mark = _port_mark_get()
    mf = _RENAMED.fullmatch(str(mark.get("old") or ""))
    # оборванный перенос на хост — первым: рядом может лежать и контейнер приложения давнего переноса («-app-»), и он не
    # сервер этих клиентов; сервер уже на хосте — не возвращать никого
    moving = _cut_move_name()
    if moving and moving not in names and _served_by_host():
        return None
    if not start and not moving and not (mf and "-prev-" in mark["old"] and mark["old"] in names and mf.group(1) not in names):
        return None
    cands = sorted((n for n in names if _RENAMED.fullmatch(n) and ("-prev-" in n or n == mark.get("old"))), key=lambda n: n[-15:])
    usual = [n for n in ("amnezia-awg2", "amnezia-awg") if n in names]

    def base(n: str) -> str:
        return _RENAMED.fullmatch(n).group(1)

    # вернуть можно только на свободное место: рядом с остатком давнего обновления или переноса панель не доводила ничего другого — ни
    # смену порта, оборванную до переименования. Контейнеру приложения место занимает и свой, как бы он сам ни назывался
    free = [n for n in cands if not (usual if "-app-" in n else base(n) in names)]
    if not start and not moving:
        old, name = mark["old"], mf.group(1)
    elif moving:
        name = moving
        old = name if name in names else max((n for n in names if _MOVED.fullmatch(n) and n.startswith(f"{name}-moved-")),
                                             key=lambda n: n[-15:], default=None)
        if old is None or old == name and not start:
            return None
    elif free:
        old = free[-1]
        name = base(old)
    elif mf and mf.group(1) in names and mark["old"] not in names:
        old = name = mf.group(1)                     # смену или перенос прервали до переименования
    elif any(base(n) in names for n in cands):
        # контейнер с обычным именем есть: выключенный — не трогаем, а созданный и ни разу не запущенный (обрыв SSH
        # между созданием и запуском при обновлении или смене порта) — запускаем: порт и конфиг у него уже свои
        return _start_created(next(base(n) for n in reversed(cands) if base(n) in names))
    else:
        # Н35 (этап 2.5, часть 4б; владелец 2026-12-14 «делай как лучше»): свой контейнер с обычным именем создан и ни разу не
        # запущен, а прежней копии рядом нет — новая установка, оборванная между созданием и запуском (сервер с сохранённым
        # конфигом: новый пишет запись «выключен» раньше конфига). Без записи «выключен» его никто не запускал, и панель
        # писала «сервера нет», пока его не запустят руками. Запускаем так же — только свой (папка сервера — папка установки),
        # не выключенный и не посреди перехода режима (его доводит следующий запуск установщика)
        name = next(iter(usual), None)
        if not name or awg_off_load().get("mode") == "container" or _mode_move_marked():
            return None
        return _start_created(name, own_only=True)
    by_mark = old == mark.get("old") or (old == name and bool(mf))
    app = by_mark and "-app-" in mark["old"]
    q, auto, shut = urllib.parse.quote, {"RestartPolicy": {"Name": "always"}}, []
    try:
        info = docker_get(f"/containers/{q(old)}/json") or {}
        st = info.get("State") or {}
        if st.get("Running") or _just(st.get("FinishedAt")):
            return None
        if old == name and ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != "no":
            return None                              # выключен руками, а не сменой порта: автозапуск у него остался
        if start:                                    # раньше всех изменений: не закрылись — следующий проход начнёт с того же места
            shut = _gate_app(name, info, app)
        if by_mark and isinstance(mark.get("conf"), str) and mark.get("dir") and mark.get("iface"):
            # в нём уже конфиг с новым портом, а Docker открывает прежний: без возврата конфига VPN бы не заработал
            docker_api("PUT", f"/containers/{q(old)}/archive?path={q(mark['dir'])}",
                       body=_tar_one(f"{mark['iface']}.conf", mark["conf"]), timeout=30)
        if moving and old != name:
            _host_move_undo()
        if old != name:
            docker_api("POST", f"/containers/{q(old)}/rename?name={q(name)}")
        if not start:
            log.warning("container %s was set aside by an interrupted move to the host or update: its name %s is back", old, name)
            if by_mark:
                _port_mark(None)
            return name
        marked = by_mark or bool(moving)             # отметка есть — автозапуск после запуска: не вышло — следующий проход пробует снова
        for what, body in (("start", None), ("update", auto)) if marked else (("update", auto), ("start", None)):
            docker_api("POST", f"/containers/{q(name)}/{what}", body=body, timeout=40)
    except (SysError, OSError) as e:
        log.warning("container %s left off, could not bring it back: %s", old, e)
        if shut and isinstance(e, SysError):
            gate_open(ports=shut)                    # порт держит чужая программа: закрывать его ей незачем (Ч6.24)
        return None
    log.warning("container %s was left off by an interrupted port change, update or move: brought back as %s and started",
                old, name)
    if by_mark:
        _port_mark(None)
    recovered.append(name)
    return name


def _host_move_undo() -> None:
    """Что оборванный перенос успел написать на хост, а в службу не включил, — в сторону, как при неудаче переноса (и как
    recover_move установщика): иначе следующий перенос на хост отказал бы («уже есть»), а установщик спрашивал бы о нём."""
    if HostTarget(config.AWG_IFACE or "awg0").exists:
        from . import movehost            # movehost импортирует system: здесь — при вызове
        movehost.undo()


def _gate_app(name: str, info: dict, app: bool = False) -> list[int]:
    """Контейнер приложения (его запускает панель, app-autostart.json; app — известно и без записи) после оборванной смены порта
    поднимается при запуске панели — через ворота порта, как любой её запуск такого контейнера (У7). Свой контейнер ставит правила
    сам. → закрытые порты."""
    if not app and name not in _app_saved():
        return []
    ports = _udp_ports(info)
    gate_need(ports)
    return ports


def _own_mount(info: dict) -> bool:
    """Свой контейнер установщика: папка его сервера — <папка установки>/awg-server/data (как our_container в install.sh).
    Папка установки не известна — не свой: не трогаем."""
    from . import selfupdate          # selfupdate импортирует system: здесь — при вызове
    try:
        want = os.path.join(selfupdate.host_dir(), "awg-server", "data").rstrip("/")
    except Exception:  # noqa: BLE001
        return False
    return any(m.get("Destination") == "/opt/amnezia/awg" and str(m.get("Source") or "").rstrip("/") == want
               for m in info.get("Mounts") or [])


def _mode_move_marked() -> bool:
    """Идёт или оборван переход режима или перенос сервера хоста (install.sh: data/mode-from, data/host-move): свой контейнер
    тогда доводит или убирает следующий запуск установщика (recover_cut), а не панель."""
    return any(os.path.exists(os.path.join(config.DATA_DIR, n)) for n in ("mode-from", "host-move"))


def _start_created(name: str, own_only: bool = False) -> str | None:
    """Контейнер сервера создан, но не запущен (State.Status «created») дольше RECOVER_AFTER: запустить. own_only — только
    свой контейнер установщика (_own_mount; Н35). → имя или None."""
    q = urllib.parse.quote
    try:
        info = docker_get(f"/containers/{q(name)}/json") or {}
        if (info.get("State") or {}).get("Status") != "created" or _just(info.get("Created")):
            return None
        if own_only and not _own_mount(info):
            return None
        _gate_app(name, info)
        docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": {"Name": "always"}})
        docker_api("POST", f"/containers/{q(name)}/start", timeout=40)
    except (SysError, OSError) as e:
        log.warning("container %s was created and not started, could not start it: %s", name, e)
        return None
    log.warning("container %s was created and not started by an interrupted install, update or port change: started", name)
    recovered.append(name)
    return name


# Контейнер приложения AmneziaVPN (1.26.0, Л10.01): правила «до панели» в нём ставить некому (свой start.sh у приложения),
# и после перезагрузки он поднимался раньше панели — клиенты секунды шли напрямую, мимо выходов и «Блокировать». Панель
# выключает ему автозапуск Docker (политика перезапуска «no») и запускает его сама, когда уже работает: её правила
# встают в его сеть сразу (событие Docker и проход). Прежняя политика — в этом файле ({"имя": "always"}), её возвращают
# «Вернуть всё напрямую», удаление панели и откат на выпуск до 1.26.0 (install.sh, app_autostart_back)
APP_AUTOSTART = os.path.join(config.DATA_DIR, "app-autostart.json")
_app_kicked: dict[str, float] = {}   # когда панель последний раз запускала контейнер (не чаще APP_KICK_EVERY)
APP_KICK_EVERY = 30


def _app_saved() -> dict[str, str]:
    try:
        with open(APP_AUTOSTART) as f:
            d = json.load(f)
        return {str(k): str(v) for k, v in d.items() if re.fullmatch(r"[a-z-]+(:\d+)?", str(v))} \
            if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _app_save(d: dict[str, str]) -> None:
    if not d:
        try:
            os.unlink(APP_AUTOSTART)
        except FileNotFoundError:
            pass
        return
    tmp = APP_AUTOSTART + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f)
        # на диск раньше, чем Docker выключит автозапуск: питание пропадало в первые секунды — файл оставался пустым, «no» считалось
        # выбором человека, и контейнер не запускал уже никто, ни после перезагрузки, ни после удаления панели (Я8б.05)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, APP_AUTOSTART)
    _fsync_dir(APP_AUTOSTART)


def app_autostart_off(name: str) -> bool:
    """Выключить автозапуск контейнеру приложения AmneziaVPN, сначала запомнив прежнюю политику; приложение вернуло её
    (переустановка сервера в нём) — снова. Политика «no» и так — ничего (своя у человека: тогда и не запускаем).
    → True, если политику сменили."""
    q = urllib.parse.quote
    info = docker_get(f"/containers/{q(name)}/json") or {}
    pol = (info.get("HostConfig") or {}).get("RestartPolicy") or {}
    cur = pol.get("Name") or "no"
    if cur == "no":
        return False
    n = int(pol.get("MaximumRetryCount") or 0)
    saved = _app_saved()
    saved[name] = f"{cur}:{n}" if cur == "on-failure" and n else cur
    _app_save(saved)                                  # сначала запомнить: иначе вернуть было бы нечего
    docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": {"Name": "no"}})
    log.info("container %s: Docker restart policy %s → no, the panel starts it after its rules", name, cur)
    return True


# Общий с установщиком замок (flock): проход панели держит его от проверки «идёт установщик» до выключения автозапуска,
# установщик при возврате ниже 1.26.0 берёт его на время записи отметки data/installing. Без него проход, проверивший
# отметку за миг до неё, выключал автозапуск уже после того, как установщик его вернул, — на старом выпуске контейнер
# после перезагрузки не поднимался (проверка У, У1)
AUTOSTART_LOCK = os.path.join(config.DATA_DIR, "autostart.lock")


@contextlib.contextmanager
def autostart_lock(wait: float = 5.0):
    """→ True — замок взят; False — не дождались (установщик держит его миллисекунды): этот шаг — в следующем проходе."""
    fd = os.open(AUTOSTART_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    got, end = False, time.monotonic() + wait
    try:
        while not got:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
            except BlockingIOError:
                if time.monotonic() >= end:
                    break
                time.sleep(0.05)
        yield got
    finally:
        os.close(fd)


def app_autostart_back() -> None:
    """Вернуть контейнерам приложения прежнюю политику перезапуска («Вернуть всё напрямую», удаление панели)."""
    saved = _app_saved()
    q = urllib.parse.quote
    for name, pol in list(saved.items()):
        n, _, c = pol.partition(":")
        try:
            if docker_get(f"/containers/{q(name)}/json") is not None:
                docker_api("POST", f"/containers/{q(name)}/update",
                           body={"RestartPolicy": {"Name": n, **({"MaximumRetryCount": int(c)} if c else {})}})
            saved.pop(name)
        except (SysError, OSError) as e:
            log.warning("container %s: could not put its restart policy back (%s): %s", name, pol, e)
    _app_save(saved)


def start_app_container(ready=None) -> str | None:
    """Контейнер приложения с выключенным панелью автозапуском стоит: запустить, как запустил бы Docker с автозапуском, —
    если его не останавливали руками (перезагрузка, перезапуск Docker, падение, нехватка памяти, `kill -9`; Т7).
    Остановленный командой Docker (`docker stop`, `docker kill`) стоит до перезапуска Docker. Перед запуском — ворота
    порта (gate_close, О1): клиенты подключатся, когда в его сети уже правила панели. ready — что должно работать до его
    запуска (режим контейнера: маршрутизатор, Ф1-01); его ошибка — наверх, контейнер не запускается. → имя или None."""
    q = urllib.parse.quote
    for name in _app_saved():
        if name in _app_kicked and time.monotonic() - _app_kicked[name] < APP_KICK_EVERY:
            continue
        try:
            info = docker_get(f"/containers/{q(name)}/json")
            st = (info or {}).get("State") or {}
            if not info or st.get("Running") or st.get("Status") != "exited" or _stopped_by_hand(info):
                continue
        except (SysError, OSError) as e:
            log.warning("container %s: could not start it: %s", name, e)
            continue
        if ready is not None:
            ready()                     # без маршрутизатора — не запускать: стража не поставить, и ворота не откроются
        ports = _udp_ports(info)
        if gate_close(ports) is False:
            continue                    # порт открыт — не запускать: клиенты прошли бы его NAT мимо выходов и «Блокировать» (Я1б.12); следующий проход — снова
        try:
            _app_kicked[name] = time.monotonic()
            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)
        except (SysError, OSError) as e:
            log.warning("container %s: could not start it: %s", name, e)
            if isinstance(e, SysError):
                gate_open(ports=ports)  # не запустился (порт занят): держать порт закрытым для чужой программы незачем (Ч6.24)
            continue
        log.warning("container %s was stopped (reboot, Docker restart or a crash): started by the panel", name)
        return name
    return None


def start_app_left() -> list[str]:
    """Удаление панели и переход в режим хоста (этап 2.2, часть 2б): контейнер приложения, который стоит только потому, что
    панель держала его автозапуск выключенным (Л10.01), а при последнем запуске Docker её не было — остановлена, сломана,
    удаление оборвалось отключением питания, — запустить, как запустил бы его Docker со своей политикой: панели после этого
    не будет. Остановленный командой Docker (руками, Т7, У2) стоит, как стоял бы и у Docker. Ворот нет — правил панели
    ждать некому. Звать после dismantle: контейнер уже без связи и файлов стража. Откат его не зовёт — правила потом ставит
    прежняя панель. Без этого удаление возвращало политику со словами «starts on its own again», а клиенты сидели без VPN
    до следующей перезагрузки (стенд части 2б: обрыв удаления, перезагрузка, то же удаление снова; панель остановлена и
    перезагрузка). → что сделано, строками для установщика (по-английски)."""
    done = []
    q = urllib.parse.quote
    for name in _app_saved():
        try:
            info = docker_get(f"/containers/{q(name)}/json")
            st = (info or {}).get("State") or {}
            if not info or st.get("Running") or st.get("Status") != "exited" or _stopped_by_hand(info):
                continue
            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)
        except (SysError, OSError) as e:
            done.append(f"AmneziaWG container {name} could not be started: {e}")
            continue
        done.append(f"AmneziaWG container {name} started: it was down only because the panel had its autostart off")
    return done


_app_hand: dict[tuple, bool] = {}     # (Id, FinishedAt) → остановлен руками: журнал Docker спрашивается раз на остановку
# Ответ «руками» — и на диске, вместе с тем, какой это запуск Docker (_docker_run): журнал Docker помнит ~256 событий, и
# проверка здоровья самой панели (3 события раз в 30 с) переписывает его за ~43 минуты — после перезапуска или
# обновления панели остановленный человеком контейнер считался упавшим и запускался (проверка У, У2). После перезапуска
# Docker или перезагрузки запись не действует: тогда запустить, как Docker с автозапуском
APP_HAND = os.path.join(config.DATA_DIR, "app-hand.json")
APP_HAND_KEEP = 16


def _docker_run(proc: str = "/proc") -> str:
    """Какой это запуск Docker: загрузка системы и время старта процессов dockerd (pid: host — /proc общий с хостом).
    Перезапуск Docker или перезагрузка его меняют. Не нашли — "" (запись «руками» тогда не действует, как без неё)."""
    try:
        with open(f"{proc}/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
        pids = [d for d in os.listdir(proc) if d.isdigit()]
    except OSError:
        return ""
    starts = []
    for d in pids:
        try:
            with open(f"{proc}/{d}/comm", errors="replace") as f:       # имя программы ядро режет до 15 байт — и посреди русской буквы
                if f.read().strip() != "dockerd":
                    continue
            with open(f"{proc}/{d}/stat") as f:
                starts.append(f"{d}:{f.read().rsplit(')', 1)[1].split()[19]}")      # поле 22: время старта
        except (OSError, IndexError):
            continue
    return f"{boot} {' '.join(sorted(starts))}" if boot and starts else ""


def _hand_load() -> dict:
    try:
        with open(APP_HAND) as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("stops"), list) else {}
    except (OSError, ValueError):
        return {}


def _hand_saved(rec: str) -> bool:
    d = _hand_load()
    return rec in d.get("stops", ()) and bool(d.get("docker")) and d["docker"] == _docker_run()


def _hand_save(rec: str) -> None:
    run_id = _docker_run()
    if not run_id:
        return
    d = _hand_load()
    stops = [x for x in d.get("stops", ()) if isinstance(x, str) and x != rec] if d.get("docker") == run_id else []
    tmp = APP_HAND + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump({"docker": run_id, "stops": (stops + [rec])[-APP_HAND_KEEP:]}, f)
        os.replace(tmp, APP_HAND)
    except OSError as e:
        log.warning("%s: %s", APP_HAND, e)


def _docker_ns(s) -> int:
    """Время Docker («2026-11-19T04:58:02.123456789Z») → наносекунды; непонятно — 0."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", str(s or ""))
    if not m:
        return 0
    sec = _docker_time(m.group(1))         # «0001-01-01…» — не запускался
    return int(sec) * 10 ** 9 + int((m.group(2) or "0").ljust(9, "0")) if sec > 0 else 0


def _stopped_by_hand(info: dict) -> bool:
    """Последний запуск контейнера кончился командой Docker («kill» в журнале событий после его StartedAt: `docker stop`,
    `docker kill`, `docker restart`, сама панель). Падение, нехватка памяти и `kill -9` процесса с хоста такой записи не
    оставляют — по коду выхода их не отличить: и то и другое 137 (Т7). Журнал Docker — в памяти, несколько сотен
    последних событий, до перезапуска Docker; записи нет или Docker не ответил — «не руками»: поднять, как поднял бы
    его Docker с автозапуском."""
    st = info.get("State") or {}
    cid, start = str(info.get("Id") or ""), _docker_ns(st.get("StartedAt"))
    key = (cid, st.get("FinishedAt"))
    if key in _app_hand:
        return _app_hand[key]
    if not cid or not start:
        return False
    rec = f"{cid} {st.get('FinishedAt')}"
    if _hand_saved(rec):                   # ответил прошлый запуск панели, Docker с тех пор не перезапускался (У2)
        _app_hand[key] = True
        return True
    flt = urllib.parse.quote(json.dumps({"container": [cid], "event": ["kill"]}))
    try:
        evs = docker_log(f"/events?since={start // 10 ** 9}&until={int(time.time()) + 1}&filters={flt}")
    except (SysError, OSError) as e:
        log.info("docker events of %s: %s", cid[:12], e)
        return False
    hand = any(int(ev.get("timeNano") or 0) > start for ev in evs)
    if len(_app_hand) > 64:
        _app_hand.clear()
    _app_hand[key] = hand
    if hand:
        _hand_save(rec)
    return hand


def docker_log(path: str) -> list[dict]:
    """Прошлые события Docker (GET /events с until — ответ кончается): строки JSON → список."""
    conn = _UnixHTTP(config.DOCKER_SOCK, 10)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        body = r.read(4 * 1024 * 1024)
        if r.status != 200:
            raise SysError(f"Docker API /events: HTTP {r.status}")
    finally:
        conn.close()
    out = []
    for line in body.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict):
            out.append(ev)
    return out


# Ворота (О1): сеть контейнера появляется при его запуске — раньше правила панели в неё не поставить, а сервер в нём
# поднимается за доли секунды. Пока панель ставит в новую сеть свои правила, входящие подключения VPN к опубликованному
# порту контейнера на хосте отбрасываются (клиенты повторяют рукопожатие через секунды). Снимает их страж входа
# (Engine._guard_input) — этой панели или снова запущенной, — отказ Docker, откат и удаление (dismantle, teardown).
# Без срока (владелец 2026-12-16, ответ А; Ч2а3.03, Ч2а5.01): до 1.27.0 ворота сами открывались через 30 с — панель упала
# сразу после запуска входа и не вернулась за это время — клиенты контейнера не панелью шли его NAT мимо выходов и
# «Блокировать» (стенд: 4351 пакет к сайту за мёртвым выходом). Цена: панель не вернулась — VPN у такого контейнера нет.
# Только пакеты на сам этот сервер (fib daddr type local), как публикация порта в Docker: соединения других контейнеров
# к чужим серверам на тот же порт проходят (мелочь А10 проверки У).
GATE_TABLE = "awgr_gate"
_gate = {"on": False, "ports": set(), "pairs": False, "why": ""}      # why — почему не закрылись в последний раз


def _udp_ports(info: dict) -> list[int]:
    out = set()
    for k, v in ((info.get("HostConfig") or {}).get("PortBindings") or {}).items():
        if str(k).endswith("/udp"):
            for b in v or ():
                p = str((b or {}).get("HostPort") or "")
                if p.isdigit() and 0 < int(p) < 65536:
                    out.add(int(p))
    return sorted(out)


def gate_close(ports: list[int]) -> bool:
    """Закрыть порты (без срока — выше). Таблица — заново, одной транзакцией: элемент со сроком от прежнего выпуска повторное
    добавление не меняет на ядре 6.8 (подводный камень 20), а на 6.18 и 7.0 — меняет; уже закрытые порты остаются — и
    закрытые прежней панелью (упала сразу после запуска входа): их откроет страж своего входа. → закрыты ли (портов нет — да):
    False — за ними запускать нельзя (gate_need, Я1б.12)."""
    if not ports:
        return True
    was = set(_gate.get("ports") or ()) or gate_ports()
    try:
        _gate_put(was | set(ports))
        _gate["on"] = True
        _gate["ports"] = set(_gate.get("ports") or ()) | set(ports)     # свои: чужие (was) — по факту, в ядре
        _gate["why"] = ""
        return True
    except (SysError, OSError, subprocess.TimeoutExpired) as e:
        why = str(msg_of(e))[:200]
        if why != _gate.get("why"):
            log.warning("closing the VPN port while the rules go in: %s", e)
        _gate["why"] = why
        return False


def gate_need(ports: list[int]) -> None:
    """Ворота перед запуском контейнера, который правил панели сам не ставит: не закрылись — SysError, и запускать нельзя. До 1.27.0
    (Я1б.12) панель писала строку в журнал и запускала всё равно: на перегруженном сервере, где nft не ответил за срок, клиенты
    первые секунды шли NAT контейнера мимо выходов и «Блокировать» — ровно там, где ворота нужнее всего."""
    if gate_close(ports) is False:
        raise SysError(Msg("sys.gate_failed", error=_gate.get("why") or ""))


def _gate_put(ports) -> None:
    """Таблица ворот с этими портами — одной транзакцией. Свои порты дополнительных входящих адресов, ведущие на них (этап 4, app/inaddr.py;
    по тому, что стоит в ядре), — своей цепочкой у каждого порта: ворота раньше перенаправления, и без них клиент, который звонит на
    203.0.113.7:443, прошёл бы в сеть контейнера без правил. Парой «адрес, порт»: чужая программа на том же порту другого адреса работает."""
    from . import inaddr
    els = ", ".join(str(p) for p in sorted(ports))
    hook = "\t\ttype filter hook prerouting priority raw; policy accept;\n"
    more = "".join(f"\tchain p{p} {{\n{hook}" + "".join(f"\t\t{m} drop\n" for m in ms) + "\t}\n"
                   for p, ms in sorted(inaddr.gate_lines(ports).items()))
    text = (f"table inet {GATE_TABLE}\ndelete table inet {GATE_TABLE}\n"
            f"table inet {GATE_TABLE} {{\n\tset ports {{\n\t\ttypeof udp dport\n\t\tflags timeout\n\t}}\n"
            f"\tchain pre {{\n{hook}"
            f"\t\tudp dport @ports fib daddr type local drop\n\t}}\n{more}}}\nadd element inet {GATE_TABLE} ports {{ {els} }}\n")
    run(["nsenter", "-t", "1", "-n", "--", "nft", "-f", "-"], input=text, timeout=15)
    _gate["pairs"] = bool(more)


def gate_follow() -> None:
    """Свои порты входящих адресов сменились, а ворота стоят (выключенный сервер, вход без стража) — закрыты должны быть нынешние, а
    ушедшие — открыты: порт убранного адреса мог занять кто-то другой."""
    ports = gate_ports()
    if ports:
        try:
            _gate_put(ports)
        except (SysError, OSError, subprocess.TimeoutExpired) as e:
            log.warning("the closed VPN port and the ports of incoming addresses: %s", e)


def gate_open(always: bool = False, ports: list[int] | None = None) -> None:
    """Снять ворота: после правил на новой цели; always — удаление панели и остановка (таблица могла остаться пустой).
    ports — только ворота этих портов (вход, чей страж встал, 1.27.0, этап 2.2): входов два и больше, а таблица ворот одна
    — снять её целиком после стража AmneziaWG значило бы открыть и порт другого входа, у которого стража ещё нет (проверка Х,
    заметка этапу 2.2). С ports и always — эти порты, даже если закрывала не эта панель (прежний её запуск, откат; Х1-07);
    без always — только те, что закрыла она сама. Таблица уходит, когда в ней не осталось ни одного порта."""
    if ports is not None:
        _gate_open_ports(ports, always)
        return
    if not (_gate["on"] or always):
        return
    try:
        run(["nsenter", "-t", "1", "-n", "--", "nft", "delete", "table", "inet", GATE_TABLE], check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("opening the VPN port: %s", e)      # срока у ворот нет: помнить, что не сняты, — следующий проход снова
        _gate["on"] = True
        return
    _gate["on"] = False
    _gate["ports"] = set()


def _gate_open_ports(ports, always: bool) -> None:
    want = {int(p) for p in ports or () if str(p).isdigit() and 0 < int(p) < 65536}
    mine = sorted(want if always else want & set(_gate.get("ports") or ()))
    if not mine:
        return
    host = ["nsenter", "-t", "1", "-n", "--", "nft"]
    try:
        for p in mine:
            # по одному: удаление элемента, которого нет (другой вход его и не закрывал), отменило бы всю пачку
            run(host + ["delete", "element", "inet", GATE_TABLE, "ports", "{", str(p), "}"], check=False, timeout=15)
            if always or _gate.get("pairs"):
                run(host + ["delete", "chain", "inet", GATE_TABLE, f"p{p}"], check=False, timeout=15)       # свои порты адресов
        left = run(host + ["list", "set", "inet", GATE_TABLE, "ports"], check=False, timeout=15)
        if left.returncode == 0 and "elements" not in (left.stdout or ""):
            run(host + ["delete", "table", "inet", GATE_TABLE], check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        # срока у ворот нет: не открылись — помнить их своими, следующий проход откроет (Engine._guard_input)
        log.warning("opening the VPN port: %s", e)
        _gate["ports"], _gate["on"] = set(_gate.get("ports") or ()) | set(mine), True
        return
    _gate["ports"] = set(_gate.get("ports") or ()) - set(mine)
    _gate["on"] = bool(_gate["ports"])


def gate_ports() -> set[int]:
    """Закрытые воротами порты — по факту, в ядре (их закрыла и прежняя панель). Ворот нет или nft не ответил — пусто."""
    try:
        p = run(["nsenter", "-t", "1", "-n", "--", "nft", "list", "set", "inet", GATE_TABLE, "ports"], check=False,
                timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    m = re.search(r"elements\s*=\s*\{([^}]*)\}", p.stdout or "", re.S) if p.returncode == 0 else None
    return {int(x.split()[0]) for x in (m.group(1).split(",") if m else []) if x.split() and x.split()[0].isdigit()}


def gate_pending() -> bool:
    """Эта панель закрыла ворота и ещё не открыла."""
    return bool(_gate["on"])


def input_ports(srv) -> list[int]:
    """Порты UDP входа на хосте — его ворота: опубликованные Docker (по `docker inspect`) и ListenPort его конфига (Docker
    не ответил — так же: у своего контейнера и у контейнера приложения порт на хосте тот же)."""
    out = set()
    try:
        out.update(_udp_ports(docker_get(f"/containers/{urllib.parse.quote(srv.name)}/json") or {}))
    except (SysError, OSError):
        pass
    try:
        p = awgserver.parse(srv.read_file(srv.conf_path) or "").port
        if 0 < p < 65536:
            out.add(p)
    except Exception:  # noqa: BLE001
        pass
    return sorted(out)


def app_autostart_forget(name: str) -> None:
    """Свой контейнер сервера под именем бывшего контейнера приложения (его заменили новым сервером установщика, Т14):
    запись «это контейнер приложения» ему не нужна — иначе панель запускала бы его остановленным руками, а удаление
    панели ставило бы ему политику приложения."""
    saved = _app_saved()
    pol = saved.pop(name, None)
    if pol is None:
        return
    # политику «no» этому имени ставила панель (запись — её). Своему контейнеру она не нужна: с ней после перезагрузки
    # его не запустит никто — ни Docker, ни панель (запись убрана). Вернуть прежнюю, потом забыть
    q = urllib.parse.quote
    try:
        info = docker_get(f"/containers/{q(name)}/json") or {}
        cur = ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no"
        if info and cur == "no":
            n, _, c = pol.partition(":")
            docker_api("POST", f"/containers/{q(name)}/update",
                       body={"RestartPolicy": {"Name": n, **({"MaximumRetryCount": int(c)} if c else {})}})
            log.info("container %s: the panel's own container, Docker restart policy back to %s", name, pol)
    except (SysError, OSError, ValueError) as e:
        log.warning("container %s: could not put its restart policy back (%s): %s", name, pol, e)
        return                                      # запись остаётся: вернём следующим проходом
    _app_save(saved)


def find_amnezia_container() -> str | None:
    if config.AWG_CONTAINER:
        return config.AWG_CONTAINER
    names = docker_containers()
    for n in ("amnezia-awg2", "amnezia-awg"):
        if n in names:
            return n
    return next((n for n in sorted(names) if n.startswith("amnezia-awg") and "-old-" not in n), None)


def find_amnezia_any() -> str | None:
    """Контейнер AmneziaWG и остановленный (откат, удаление, режим хоста; проверка Ф, Ф2-02): работающий — как
    find_amnezia_container, иначе остановленный с обычным именем (`docker ps -a`, как uninstall() в install.sh). Без этого
    остановленный вход оставался записан в сети связи, которую снятие удаляет, и Docker больше не запускал его вовсе
    («network … not found»), а его файл стража оставался. discover() его не зовёт: панель ведёт только работающий вход."""
    name = find_amnezia_container()
    if name:
        return name
    try:
        cs = docker_get("/containers/json?all=1") or []
    except (SysError, OSError):
        return None
    names = {n.lstrip("/") for c in cs for n in c.get("Names", [])}
    return next((n for n in ("amnezia-awg2", "amnezia-awg") if n in names), None)


awg_switched: list[tuple[str, str]] = []   # («on» | «on_failed», имя или ошибка) — для событий движка (Engine._sync_awg_switch)


def discover(awg_on: bool = True, missing_ok: bool = False, live: bool = False) -> Target:
    """Находит сервер AWG согласно AWG_MODE (auto | container | host). missing_ok — проход панели: контейнера AmneziaWG нет
    совсем (awg_gone, Ч2а2.01) или он не запускается (awg_down, Ш3.10) — цель и тогда маршрутизатор, а не ошибка «контейнера
    нет» (её получают остальные: удаление не должно создавать маршрутизатор заново); live — прежняя цель прохода жива. awg_on — выключатель AmneziaWG (этап 2.3, часть 1б;
    Р3, С7): выключен — сервер AmneziaWG этой цели — его файлы (AwgOff), а не работающий вход или служба: в режиме контейнера
    маршрутизатор и вход WireGuard работают без него (остановленный вход находится, а не «контейнера нет»), контейнер
    приложения панель не запускает. Включили — выключенный выключателем вход запускается здесь же (прежняя политика,
    ворота у поставленного не панелью), раньше, чем его ищут."""
    mode = config.AWG_MODE
    if mode == "container" and missing_ok:
        docker_get("/containers/json?all=1")        # Docker молчит — ошибка связи сразу, а не «контейнера нет» через 40 с
    if mode in ("auto", "container"):
        if awg_on:
            try:
                name = awg_switch_on_container(ready=_router_up)
                if name:
                    awg_switched.append(("on", name))
            except Exception as e:  # noqa: BLE001 — не включился: стоит, как стоял (VPN AmneziaWG нет, мимо — ничего)
                awg_switched.append(("on_failed", str(e)))
            # не запустился — пока выключенный: маршрутизатор и WireGuard работают дальше (а не «контейнера нет» — без цели
            # у клиентов WireGuard не стало бы ничего); следующий проход попробует снова
            awg_on = awg_off_load().get("mode") != "container"
        if awg_on:
            # контейнер приложения после перезагрузки запускает панель (Л10.01) — и только когда маршрутизатор работает (Ф1-01)
            start_app_container(ready=_router_up)
            name = find_amnezia_container() or recover_renamed()
        else:
            # выключен: и остановленный (обычно — остановленный); отложенному оборванным переносом — его имя назад
            name = find_amnezia_any() or recover_renamed(start=False)
        if mode == "container" and missing_ok and (config.AWG_CONTAINER or not name):
            gone = awg_gone(hand=awg_on)
            if gone is not None:
                return router_target(gone)
        if name:
            if not awg_on:
                return router_target(awg_off_container(name))
            _port_mark_done(name)
            try:
                srv = _container_target(name)
            except SysError:
                # AWG_CONTAINER в .env (его имя находится и остановленным): остановлен командой Docker — как выключенный
                if awg_hand_stopped() == name:
                    return router_target(awg_off_container(name, hand=True))
                down = awg_down(_router_up, live) if mode == "container" and missing_ok else None       # и между перезапусками Docker
                if down:
                    return discover(awg_on, missing_ok, live) if down is True else router_target(down)
                raise
            _fallen["name"] = None
            if not isinstance(srv, ContainerTarget):
                return srv
            # режим контейнера (1.27.0): сеть правил — маршрутизатор, контейнер AmneziaWG — его вход
            try:
                return router_target(srv)
            except Exception:
                routernet.close_input(srv)  # вход работает, а дороги в маршрутизатор нет: не своим NAT мимо него (Ф1-01)
                raise
        # выключатель «включён», а контейнер остановлен командой Docker (часть 1г; ответ владельца 2026-12-07 08:38): цель — как
        # у выключенного (маршрутизатор, выходы и сервер WireGuard работают дальше), а не «контейнера нет»: иначе панель теряла
        # цель и у клиентов WireGuard останавливались выходы. Упавшего сам поднимет Docker или панель (awg_down, Ш3.10)
        hand = awg_hand_stopped() if awg_on else None
        if hand:
            return router_target(awg_off_container(hand, hand=True))
        down = awg_down(_router_up, live) if awg_on and mode == "container" and missing_ok else None
        if down:
            return discover(awg_on, missing_ok, live) if down is True else router_target(down)
        if mode == "container":
            raise SysError(Msg("sys.no_container"))
    t = HostTarget(config.AWG_IFACE or "awg0")
    if not awg_on and t.exists:
        t.awg_off_srv = awg_off_host(t)     # служба остановлена: сервер — его файлы (Engine._sync_awg_switch её держит такой)
    return t


def _router_up() -> dict:
    """Связь и маршрутизатор — до запуска панелью контейнера, поставленного не панелью (Ф1-01): нет — SysError, контейнер
    стоит (VPN нет, но и мимо маршрутизатора ничего). Подсеть связи при её создании — мимо сетей Docker; сеть уже есть
    (обычно) — та же; и мимо подсетей всех трёх серверов (client_nets). → адреса связи."""
    lay = routernet.ensure_link(busy=lambda: client_nets(_stopped_awg_net()))
    info = routernet.ensure_router(lay)
    if not (info.get("State") or {}).get("Running"):
        raise SysError(Msg("sys.container_stopped", name=config.ROUTER_NAME))
    return lay


def router_target(srv: Target) -> RouterTarget:
    """Режим контейнера (1.27.0): сеть связи и маршрутизатор (нет — создать, стоит — запустить), вход — к связи с
    постоянным адресом. Сеть правил — маршрутизатор; сервер — srv (выключенный AmneziaWG — AwgOff: к связи его не тянем —
    его сети нет, а записан он в ней и так)."""
    lay = routernet.ensure_link(busy=lambda: client_nets(_client_net(srv)))
    if lay.get("from") == "veth":
        # снова macvlan: концы прежней пары veth — прочь раньше, чем Docker даст те же адреса интерфейсам новой связи
        old = (docker_get(f"/containers/{urllib.parse.quote(config.ROUTER_NAME)}/json") or {}).get("State") or {}
        routernet.drop_veth([old.get("Pid") if old.get("Running") else None, srv.pid])
    info = routernet.ensure_router(lay)
    st, refused = info.get("State") or {}, None
    if not st.get("Running") or not st.get("Pid"):
        raise SysError(Msg("sys.container_stopped", name=config.ROUTER_NAME))
    pid = int(st["Pid"])
    if isinstance(srv, AwgOff):
        # выключен: сети у него нет — ни пары veth, ни подключения (записан в связи он и так). А мост связи в маршрутизаторе —
        # как всегда: на нём адрес маршрутизатора, к нему — пара входа WireGuard (после перезапуска маршрутизатора или
        # Docker без моста цель терялась — «у маршрутизатора нет адреса связи», сетевая проверка задания veth)
        if lay.get("driver") == "veth":
            routernet.ensure_bridge(lay, pid)
    elif lay.get("driver") == "veth":
        # запасной способ: мост и пару кладёт панель — каждый проход проверяет, на месте ли они (Docker их не помнит); пару
        # входа WireGuard — Engine._sync_wg_input, когда он запущен
        routernet.ensure_veth(lay, pid, srv.pid, "awg")
    else:
        try:
            routernet.connect(srv.name, lay["awg"])
        except SysError as e:
            # Docker отказал одному входу (его адрес в связи занят): без интернета только его клиенты, его страж закрыт, причину скажет
            # Engine._link_lost, а проход идёт дальше — раньше выходы вставали у клиентов всех трёх серверов (Я1б.09)
            refused = msg_of(e)
    p = run(["nsenter", "-t", str(pid), "-n", "--", "ip", "-j", "-4", "addr"], check=False, timeout=10)
    iface = routernet.iface_of(p.stdout, lay["router"])
    if not iface:
        raise SysError(Msg("sys.router_no_link", name=config.ROUTER_NAME, ip=lay["router"]))
    t = RouterTarget(config.ROUTER_NAME, pid, iface, st.get("StartedAt", ""), srv, lay)
    t.link_refused = refused
    return t


def _wg_subnet() -> str | None:
    """Подсеть сервера WireGuard из его конфига на диске (нет — None)."""
    from . import wginput
    try:
        return wginput.subnet()
    except Exception:  # noqa: BLE001
        return None


def _client_net(srv: Target) -> str | None:
    try:
        return awgserver.network_of(srv.read_file(srv.conf_path) or "")
    except Exception:  # noqa: BLE001
        return None


def _stopped_awg_net() -> str | None:
    """Подсеть AmneziaWG, пока его контейнер ещё не запущен (_router_up) — из его файлов; контейнера нет — None."""
    try:
        name = find_amnezia_any()
        return _client_net(awg_off_container(name)) if name else None
    except Exception:  # noqa: BLE001
        return None


def client_nets(awg: str | None) -> list[str]:
    """Подсети клиентов всех трёх серверов (awg — подсеть AmneziaWG). Связь, созданная заново (сеть убрали, переход между видами
    связи), обходит их: иначе адреса входов совпали бы с адресами клиентов. Один список на все места, где связь создают: о WireGuard
    забывали (проверка Ц, Ц1-03), о SOCKS5 — тоже (Я13а.08). Не прочиталась — её здесь нет, а остальные — есть."""
    from . import socksbox
    try:
        socks = socksbox.subnet()
    except Exception:  # noqa: BLE001
        socks = None
    return [n for n in (awg, _wg_subnet(), socks) if n]


# ============================================================ сервер на хосте
def _sha_file(p: str) -> str | None:
    try:
        with open(p, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


HOST_PROGRAMS = ("awg", "awg-quick", "amneziawg-go")             # в HOST_BIN_DIR (так с первых выпусков режима хоста)
WG_PROGRAMS = ("wg", "wg-quick")                                  # в WG_BIN_DIR — своя папка панели (Ц2-03)


def install_host_runtime(t: HostTarget) -> bool:
    """Ставит на хост awg, awg-quick, amneziawg-go (HOST_BIN_DIR), wg и wg-quick (сервер WireGuard на хосте, 1.27.0, этап
    2.2; сборка статическая — как awg; в своей папке WG_BIN_DIR, чужие не трогаются) и unit systemd. True — что-то
    обновлено."""
    changed = False
    for name, where in [(n, HOST_BIN_DIR) for n in HOST_PROGRAMS] + [(n, WG_BIN_DIR) for n in WG_PROGRAMS]:
        src = shutil.which(name)
        if not src:
            raise SysError(f"{name} is missing in the panel image")
        dst = t.host_path(f"{where}/{name}")
        if _sha_file(src) != _sha_file(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            tmp = dst + ".awgr-new"
            shutil.copyfile(src, tmp)
            os.chmod(tmp, 0o755)
            os.replace(tmp, dst)   # замена «на лету» безопасна для работающего процесса
            changed = True
    unit = t.host_path(HOST_UNIT)
    try:
        with open(unit) as f:
            current = f.read()
    except OSError:
        current = None
    if current != UNIT_TEXT:
        t.write_file(HOST_UNIT, UNIT_TEXT, 0o644)
        t.native(["systemctl", "daemon-reload"], check=False)
        changed = True
    return changed


def init_host_server(t: HostTarget, port: int, subnet: str, params: dict[str, str], start: bool = True) -> None:
    """Новый сервер AmneziaWG на хосте. start=False — выключателем «выключен» (новая установка, этап 2.5, часть 3б): запись
    выключателя — первой (как awg_switch_off_host: оборвётся дальше — следующий проход сделает сервер снова, выключенным), служба
    не включается и не запускается, порт ничего не слушает; правило ufw — как у любого нового сервера (включат — порт уже
    открыт: включение открывает в ufw только порт, сменённый, пока он был выключен)."""
    if t.exists and not awg_absent(t):
        raise SysError(Msg("srv.already_exists"))
    t.awg_off_srv = None                    # «сервера нет» этого прохода (Ч2а2.01) — уже нет
    if not start:
        awg_off_save({"mode": "host", "unit": t.unit, "at": time.time()})
    install_host_runtime(t)
    priv, _ = genkey()
    sc = awgserver.new_server(priv, port, subnet, params)
    t.write_file(t.conf_path, sc.render())
    t.write_file(t.clients_table_path, "[]")
    if start:
        t.native(["systemctl", "enable", "--now", f"awg-quick@{t.iface}"], timeout=60)
    open_firewall_udp(t, port)
    t.exists = True


# Порт новой установки сразу на хосте (AWG_INIT_PORT в окружении контейнера панели) остаётся там, пока контейнер не
# пересоздадут, — и панель, не найдя сервера, делала по нему новый пустой: после переноса сервера в свой контейнер, который
# оборвало питание (Ч4б.01), после замены сервера, когда установщик уже отложил прежний (Ч4б.09), после пропажи конфига. Теперь
# сервер по нему делается один раз. Запись — файлом, а не в state.json: восстановление копии заменяет состояние целиком, а новая
# установка поверх сохранённых настроек должна его сделать снова — установщик пишет «want <порт>», панель — «made <порт>»
INIT_SERVER = os.path.join(config.DATA_DIR, "init-server")


def init_port(there: bool) -> int:
    """Порт, на котором панель режима хоста ещё должна сделать новый сервер AmneziaWG, или 0. there — сервер на хосте есть:
    сделан, запомнить. Записи нет (`.env` руками) — сделать; «want» с другим портом — просил не этот контейнер панели, а новая
    установка, которая ещё не запустила свой; запись не читается — не делать."""
    port = config.AWG_INIT_PORT
    if not port:
        return 0
    try:
        with open(INIT_SERVER) as f:
            rec = f.read().split()
    except FileNotFoundError:
        rec = []
    except OSError as e:
        log.warning("init-server: %s", e)
        return 0
    if rec[:1] == ["made"]:
        return 0
    if there:
        tmp = INIT_SERVER + ".tmp"
        try:
            with open(tmp, "w") as f:
                f.write(f"made {port}\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, INIT_SERVER)
        except OSError as e:            # нет места: проход из-за этого не останавливать, следующий запишет
            log.warning("init-server: %s", e)
        return 0
    return 0 if rec[:1] == ["want"] and rec[1:] != [str(port)] else port


def keys_stay(d: str | None, what: str) -> str:
    """Хвост строки о снятом сервере WireGuard или SOCKS5: где остались его ключи и пользователи. Удаление панели, которое
    уносит и их («Remove them too» — серверы или папку панели; AWGR_DROP, AWGR_PURGE установщика), — без него: «stay in …»
    стояло за две строки до «removed» (Ч1б.05)."""
    going = "1" in (os.environ.get("AWGR_DROP"), os.environ.get("AWGR_PURGE"))
    return f" ({what} stay in {d})" if d and not going else ""


# Пометка правил ufw, которые добавляют панель и установщик (этап 2.4, часть 6б; install.sh: UFW_MARK): удаление панели «убрать
# всё» находит по ней и порты, оставшиеся после смены порта
UFW_MARK = "awg-router"


def open_firewall_udp(t: HostTarget, port: int) -> None:
    """Если на хосте включён ufw — открыть UDP-порт сервера, с пометкой панели (ufw без пометок, старше 0.35, — без неё). ufw не ответил
    за срок (его держит другая программа) — без него: из-за чужой программы копия оставалась восстановленной наполовину (Я14.11)."""
    try:
        p = t.native(["ufw", "status"], check=False)
        if p.returncode == 0 and "Status: active" in p.stdout:
            r = t.native(["ufw", "allow", f"{port}/udp", "comment", UFW_MARK], check=False)
            if getattr(r, "returncode", 0) != 0:
                t.native(["ufw", "allow", f"{port}/udp"], check=False)
    except subprocess.TimeoutExpired:
        log.warning("ufw did not answer: port %s/udp may be closed", port)
    except OSError:
        pass


# Порты, на которые не попадает случайный порт AmneziaWG: другие VPN, VoIP, STUN, обнаружение в
# локальной сети — их часто режут операторы и DPI. Тот же список — AWG_AVOID в install.sh (тест
# PortsTest); вручную такой порт выбрать можно.
AWG_AVOID = frozenset({1080, 1194, 1701, 1723, 1812, 1813, 1900, 3478, 3479, 4500, 5060, 5061, 5353, 5355})
# UDP 53 в сети сервера AWG занимает DNS на сервере (dnsproxy.py на адресе сервера в туннеле)
AWG_RESERVED = frozenset({53})


# ======================================================================= демо
class DemoTarget(Target):
    """DRY_RUN: настоящие файлы в data/demo-root, команды не выполняются."""
    kind = "demo"

    def __init__(self):
        super().__init__("amnezia-awg2 (demo)", 4242, "awg0", "/opt/amnezia/awg/awg0.conf", "demo")
        self.root = os.path.join(config.DATA_DIR, "demo-root")
        self.log: list[str] = []
        self.handshakes: dict[str, float] = {}
        self.born = time.time()
        self._seed()

    def host_path(self, p: str) -> str:
        return self.root + p

    def _cmd(self, cmd):
        self.log.append(" ".join(cmd))
        self.log[:] = self.log[-200:]
        out = ""
        if cmd[:2] == ["nft", "list"]:
            out = "table ip awgr {}"
        if cmd[:3] == ["nft", "-j", "list"] and cmd[-1] == nftgen.ACCT_TABLE:
            out = self._acct_dump()
        if cmd[:3] == ["nft", "-j", "list"] and cmd[-1] == nftgen.RACCT_TABLE:
            out = self._racct_dump()
        if cmd[:1] == ["ip"] and "-j" in cmd:
            out = "[]"
        if len(cmd) > 3 and cmd[1] == "show" and cmd[-1] == "dump":
            if cmd[2] == self.iface:
                out = self._server_dump()
            else:
                hs = int(self.handshakes.get(cmd[2], time.time() - 20))
                out = ("priv\tpub\t0\toff\n"
                       f"PEER\t(none)\t203.0.113.7:51820\t0.0.0.0/0\t{hs}\t{int(time.time()) % 900000 * 731}\t"
                       f"{int(time.time()) % 900000 * 113}\t25\n")
        return subprocess.CompletedProcess(cmd, 0, out, "")

    def ns(self, cmd, **kw):
        return self._cmd(cmd)

    def native(self, cmd, **kw):
        return self._cmd(cmd)


    def restart(self) -> None:
        self.log.append("docker restart amnezia-awg2")

    def stays_up(self, secs: float = None, hold: float = None) -> bool:
        return True

    def stop(self) -> None:
        self.log.append("docker stop amnezia-awg2")

    def start(self) -> None:
        self.log.append("docker start amnezia-awg2")

    def change_port(self, old_port: int, new_port: int, old_conf: str | None) -> None:
        self.log.append(f"recreate amnezia-awg2 with port {new_port}/udp")

    def psk_for_new_client(self) -> str:
        return (self.read_file(f"{self.dir}/wireguard_psk.key") or "").strip()

    def _server_dump(self) -> str:
        sc = awgserver.parse(self.read_file(self.conf_path) or "")
        now = time.time()
        grow = int(now - self.born)
        lines = ["priv\tpub\t47823\toff"]
        for i, p in enumerate(sc.peers):
            if not p.enabled:
                continue
            age = [40, 300, 15, 4000, 86400 * 3, 0, 25, 9][i % 8]
            hs = int(now - age) if age else 0
            lines.append(f"{p.public_key}\t{p.psk or '(none)'}\t198.51.100.{20 + i}:{40000 + i}\t"
                         f"{p.allowed_ips}\t{hs}\t{(i + 1) * 98_304_000 + grow * 40_000 * (i + 1)}\t"
                         f"{(i + 1) * 734_003_200 + grow * 300_000 * (i + 1)}\t0")
        return "\n".join(lines) + "\n"

    def _acct_dump(self) -> str:
        """Таблица учёта трафика по выходам: у каждого клиента часть трафика идёт напрямую,
        часть через выходы 1 и 2 (если такие добавлены в демо)."""
        sc = awgserver.parse(self.read_file(self.conf_path) or "")
        grow = int(time.time() - self.born)
        items = [{"rule": {"family": "ip", "table": nftgen.ACCT_TABLE, "chain": "c_acct",
                           "comment": nftgen.acct_marker(self.iface)}}]
        sets = {"up": [], "down": []}
        for i, p in enumerate(sc.peers):
            if not p.enabled:
                continue
            ip = p.allowed_ips.split("/")[0]
            for ifn, share in (("eth0", 5), ("awgr1", 3), ("awgr2", 1)):
                base = (i + 1) * share
                for name, rate in (("up", 4_000), ("down", 30_000)):
                    b = base * grow * rate
                    sets[name].append({"elem": {"val": {"concat": [ip, ifn]},
                                                "counter": {"packets": b // 900, "bytes": b}}})
        for name, elems in sets.items():
            items.append({"set": {"family": "ip", "name": name, "table": nftgen.ACCT_TABLE,
                                  "type": ["ipv4_addr", "ifname"], "elem": elems}})
        return json.dumps({"nftables": items})

    def _racct_dump(self) -> str:
        """Таблица учёта по правилам (1.24.0): у каждого клиента немного трафика по первым трём правилам и больше —
        «По умолчанию». Номера, которых у клиента нет, панель не считает."""
        sc = awgserver.parse(self.read_file(self.conf_path) or "")
        grow = int(time.time() - self.born)
        items = [{"rule": {"family": "ip", "table": nftgen.RACCT_TABLE, "chain": "c_racct",
                           "comment": nftgen.racct_marker(self.iface)}}]
        sets = {"up": [], "down": []}
        for i, p in enumerate(sc.peers):
            if not p.enabled:
                continue
            ip = p.allowed_ips.split("/")[0]
            for slot, share in ((0, 4), (1, 2), (2, 1), (config.RULE_DEFAULT_SLOT, 3)):
                for name, rate in (("up", 3_000), ("down", 25_000)):
                    b = (i + 1) * share * grow * rate
                    sets[name].append({"elem": {"val": {"concat": [ip, slot]}, "counter": {"packets": b // 900, "bytes": b}}})
        for name, elems in sets.items():
            items.append({"set": {"family": "ip", "name": name, "table": nftgen.RACCT_TABLE,
                                  "type": ["ipv4_addr", "mark"], "elem": elems}})
        return json.dumps({"nftables": items})

    def _seed(self) -> None:
        if os.path.exists(self.host_path(self.conf_path)):
            return
        import base64
        import secrets as _s

        def key():
            return base64.b64encode(_s.token_bytes(32)).decode()
        psk = key()
        params = awgserver.generate_params(True)
        sc = awgserver.ServerConf()
        sc.iface = [("PrivateKey", key()), ("Address", "10.8.1.0/24"), ("ListenPort", "47823")]
        for k, v in params.items():
            sc.set(k, v)
        rows = []
        for i, name in enumerate(["Anna iPhone", "Anna MacBook", "Dad", "Office router",
                                  "Living room TV", "Guest"]):
            pk = key()
            sc.peers.append(awgserver.Peer(pk, psk, f"10.8.1.{i + 1}/32"))
            rows.append({"clientId": pk, "userData": {"clientName": name,
                                                      "creationDate": awgserver.amnezia_date()}})
        self.write_file(self.conf_path, sc.render())
        self.write_file(f"{self.dir}/wireguard_psk.key", psk + "\n")
        self.write_file(self.clients_table_path, awgserver.render_clients_table(rows))
