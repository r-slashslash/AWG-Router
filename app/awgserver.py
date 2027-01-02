"""Модель серверного конфига AmneziaWG: чтение/запись, параметры, клиентские конфиги.

Формат записи совместим с приложением AmneziaVPN:
  * разделитель « = » (приложение разбирает строки по нему);
  * I1–I5 на сервере хранятся закомментированными «# I1 = …» — это клиентские
    параметры, приложение читает их оттуда при повторном сканировании сервера;
  * отключённые панелью клиенты остаются в файле закомментированным блоком
    «# [Peer]», чтобы их адрес не занял никто другой.
"""
from __future__ import annotations

import base64
import functools
import ipaddress
import json
import re
import secrets
import struct
import time
import unicodedata
import zlib
from dataclasses import dataclass, field

from . import cps
from .i18n import Msg, MsgError

QUICK_ONLY = {"address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown",
              "saveconfig"}

# Параметры обфускации: ключ → (тип, сторона)
#   server — должен совпадать у сервера и клиентов
#   client — задаётся только клиенту (на сервере хранится для выдачи клиентам)
AWG_PARAMS: dict[str, tuple[str, str]] = {
    "Jc": ("int", "client"), "Jmin": ("int", "client"), "Jmax": ("int", "client"),
    "S1": ("int", "server"), "S2": ("int", "server"), "S3": ("int", "server"), "S4": ("int", "server"),
    "H1": ("hrange", "server"), "H2": ("hrange", "server"),
    "H3": ("hrange", "server"), "H4": ("hrange", "server"),
    "I1": ("text", "client"), "I2": ("text", "client"), "I3": ("text", "client"),
    "I4": ("text", "client"), "I5": ("text", "client"),
    "HeaderProtectionKey": ("key", "server"),
    "ContentPaddingAddition": ("range", "client"),
    "RekeyAfterTime": ("range", "client"), "RekeyTimeout": ("range", "client"),
    "RejectAfterTime": ("range", "client"), "KeepaliveTimeout": ("range", "client"),
    "MaxHandshakeAttempts": ("range", "client"),
    "RandomTrailers": ("bool", "client"), "DisableCookies": ("bool", "client"),
}
PARAM_ORDER = list(AWG_PARAMS)
I_KEYS = {"I1", "I2", "I3", "I4", "I5"}
_CANON = {k.lower(): k for k in list(AWG_PARAMS) + [
    "PrivateKey", "Address", "ListenPort", "MTU", "DNS", "PostUp", "PostDown", "PreUp", "PreDown",
    "Table", "SaveConfig", "FwMark", "PublicKey", "PresharedKey", "AllowedIPs", "Endpoint",
    "PersistentKeepalive"]}

KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\Z")
DISABLED_MARK = "#awgr:disabled"
DISABLED_END = "#[end]"             # конец блока отключённого (render)
LAST_MARK = "#awgr:last"            # последний занятый адрес — для приложения (ServerConf._last_seen)

DEFAULT_I1 = cps.ICLOUD_I1         # DNS-ответ icloud.com со случайными ID и TTL


def upgrade_i1(sc: "ServerConf") -> bool:
    """Одинаковый у всех I1 AmneziaVPN → DNS-ответ icloud.com со случайными полями.
    I1 — параметр клиента: сервер не перезапускается, старые конфиги клиентов работают."""
    if not cps.is_amnezia(sc.get("I1") or ""):
        return False
    sc.set("I1", cps.ICLOUD_I1)
    return True


class ServerConfError(MsgError, ValueError):
    pass


# Пределы меньше 65535: Jc от 127 amneziawg-go не принимает — новые конфиги не подключаются (Л4.05); S1–S4 от ~65 360
# пакет рукопожатия не помещается в UDP, а S4 = 65535 роняет сервер (Л4.08). 65 000 — всё, что работает сейчас, проходит
INT_MAX = {"Jc": 126, "S1": 65000, "S2": 65000, "S3": 65000, "S4": 65000}
AWG_BOOL = ("on", "off", "1", "0")  # других слов сам `awg` не берёт (у сервера их пишет панель)
S_MIN = 12                          # с HeaderProtectionKey каждое из S1–S4 — не меньше: иначе AmneziaWG не запускается (Я6а.08)


def canon(k: str) -> str:
    return _CANON.get(k.strip().lower(), k.strip())


@dataclass
class Peer:
    public_key: str
    psk: str = ""
    allowed_ips: str = ""
    extra: list[tuple[str, str]] = field(default_factory=list)
    enabled: bool = True

    @property
    def ip(self) -> str | None:
        """Адрес клиента: первый адрес (/32), а когда записаны одни сети — первая из них."""
        return _addrs(self.allowed_ips)[0]

    @property
    def nets(self) -> tuple[str, ...]:
        """Остальное, что сервер от него пускает: сеть за роутером-клиентом, второй адрес (app/behind.py)."""
        return _addrs(self.allowed_ips)[1]


@functools.lru_cache(maxsize=4096)
def _addrs(allowed_ips: str) -> tuple[str | None, tuple[str, ...]]:
    """AllowedIPs клиента → (его адрес, остальные его сети IPv4). Спрашивают на каждого клиента каждый проход."""
    nets = []
    for a in re.split(r"[,\s]+", allowed_ips):
        try:
            n = ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        if n.version == 4 and n not in nets:
            nets.append(n)
    if not nets:
        return None, ()
    ip = str(next((n for n in nets if n.prefixlen == 32), nets[0]).network_address)
    return ip, tuple(str(n) for n in nets if str(n) != f"{ip}/32")


def allowed_ips_ok(value: str) -> bool:
    """AllowedIPs клиента из резервной копии (Л4.02): каждый элемент — правильная сеть, не «весь интернет» (/0, ни IPv4, ни
    IPv6) и хотя бы один — IPv4 (адрес клиента). Неверное значение клало сервер (VPN ни у кого), а 0.0.0.0/0 у клиента
    уводил весь трафик самого сервера в туннель к нему (на хосте — ни связи, ни SSH, ни панели). Сети за клиентом
    (роутер «сайт-к-сайту») можно; строже («только /32 из подсети») отказало бы копиям серверов с такими клиентами."""
    nets = _allowed_nets(value)
    # сеть больше /8 за клиентом не бывает (у роутера «сайт-к-сайту» — 10.0.0.0/8, fd00::/8 и меньше): /1–/7 — тот же
    # «весь интернет» частями (0.0.0.0/1 + 128.0.0.0/1 копируют из конфигов клиентов) или его заметная доля (Т12). Кроме
    # всей частной сети IPv6 fc00::/7 (её так и пишут у роутера) — это заведомо не интернет (проверка У, У4)
    return bool(nets) and all(n.prefixlen >= ALLOWED_MIN_PREFIX or (n.version == 6 and n.subnet_of(ULA)) for n in nets) \
        and any(n.version == 4 for n in nets) and not covers_all(nets)


ALLOWED_MIN_PREFIX = 8
ULA = ipaddress.ip_network("fc00::/7")


def _allowed_nets(value: str) -> list:
    parts = [a for a in re.split(r"[,\s]+", value or "") if a]
    try:
        return [ipaddress.ip_network(a, strict=False) for a in parts]
    except ValueError:
        return []


def covers_all(nets) -> bool:
    """Сети вместе покрывают весь IPv4 или весь IPv6 (/8 и меньше, но сотнями кусков, или у разных клиентов: сервер
    на хосте ставит маршруты всех клиентов — его собственный трафик ушёл бы в туннель, Т12)."""
    return any(any(n.prefixlen == 0 for n in ipaddress.collapse_addresses([x for x in nets if x.version == v]))
               for v in (4, 6))


def peers_cover_all(peers) -> bool:
    """AllowedIPs всех клиентов вместе — весь интернет (копия: у каждого по отдельности — меньше)."""
    return covers_all([n for p in peers for n in _allowed_nets(p.allowed_ips)])


@dataclass
class ServerConf:
    iface: list[tuple[str, str]] = field(default_factory=list)  # порядок сохраняется
    commented: dict[str, str] = field(default_factory=dict)     # «# I1 = …»
    peers: list[Peer] = field(default_factory=list)

    # -------------------------------------------------------------- доступ
    def get(self, key: str, default: str = "") -> str:
        key = canon(key)
        for k, v in self.iface:
            if k == key:
                return v
        if key in I_KEYS:
            return self.commented.get(key, default)
        return default

    def set(self, key: str, value: str | None) -> None:
        key = canon(key)
        if key in I_KEYS:
            # I1–I5 на сервере — только комментарием (как у Amnezia)
            self.iface = [(k, v) for k, v in self.iface if k != key]
            if value:
                self.commented[key] = value
            else:
                self.commented.pop(key, None)
            return
        for i, (k, _) in enumerate(self.iface):
            if k == key:
                if value in (None, ""):
                    del self.iface[i]
                else:
                    self.iface[i] = (k, str(value))
                return
        if value not in (None, ""):
            self.iface.append((key, str(value)))

    @property
    def port(self) -> int:
        try:
            return int(self.get("ListenPort") or 0)
        except ValueError:
            return 0

    @property
    def network(self) -> ipaddress.IPv4Interface | None:
        """Первый IPv4 из всех строк Address: awg-quick их складывает, и в файле, написанном руками, IPv6 бывает первой (Я6а.07)."""
        for a in self._addresses():
            try:
                i = ipaddress.ip_interface(a)
            except ValueError:
                continue
            if i.version == 4:
                return i
        return None

    def _addresses(self) -> list[str]:
        return [a for k, v in self.iface if k == "Address" for a in re.split(r"[,\s]+", v) if a]

    def set_network(self, addr: str) -> None:
        """Подсеть сменили: новый адрес IPv4 — вместо всех прежних, в какой бы строке они ни были (с двумя сервер встал бы сразу с
        двумя подсетями); IPv6 человека остаётся."""
        rest = [a for a in self._addresses() if ":" in a]
        at = next((i for i, (k, _) in enumerate(self.iface) if k == "Address"), len(self.iface))
        self.iface = [kv for kv in self.iface if kv[0] != "Address"]
        self.iface.insert(at, ("Address", ", ".join([str(addr), *rest])))

    def params(self) -> dict[str, str]:
        return {k: self.get(k) for k in PARAM_ORDER if self.get(k)}

    def peer(self, pk: str) -> Peer | None:
        return next((p for p in self.peers if p.public_key == pk), None)

    # --------------------------------------------------------- адреса
    def used_ips(self) -> set[str]:
        out = {p.ip for p in self.peers if p.ip}
        net = self.network
        if net:
            out.add(str(net.ip))
        return out

    def next_ip(self) -> str:
        net = self.network
        if not net:
            raise ServerConfError(Msg("srv.no_address"))
        used = self.used_ips()
        for host in net.network.hosts():
            s = str(host)
            if s not in used:
                return s
        raise ServerConfError(Msg("srv.subnet_full"))

    @property
    def shared(self) -> bool:
        """Файл AmneziaWG (в нём есть маскировка): его правит и приложение. Файлы WireGuard и SOCKS5 — только панель."""
        return any(k in AWG_PARAMS for k, _ in self.iface)

    def _last_seen(self, peers: list[Peer]) -> dict[int, str]:
        """Новому клиенту приложение берёт адрес, следующий за последним «AllowedIPs = » в файле (строки с решёткой — тоже), и занят ли он, не
        смотрит. Последним в файле бывает не самый старший: панель даёт новому первый свободный адрес, а отключённые стоят первыми (render) — и
        новому достался бы адрес отключённого. Поэтому под клиентом, до которого записан адрес старше, — строка с тем адресом: кого бы
        приложение ни удалило, последней остаётся верная.
        → место в peers → строка."""
        net = self.network
        if not net or not self.shared:
            return {}
        out, top, free = {}, None, None
        for i, p in enumerate(peers):
            a = ipaddress.ip_address(p.ip) if p.ip else None
            if a and a in net.network and (top is None or a > top):
                top = a
            if top is None or not p.enabled and i + 1 < len(peers) and not peers[i + 1].enabled:
                continue
            if not free and (int(top) & 255 >= 254 or top + 1 not in net.network):  # отсюда приложение ушло бы в другую подсеть — ему первый свободный
                try:
                    free = ipaddress.ip_address(self.next_ip()) - 1
                except ServerConfError:
                    return out
            if re.split(r"[/,\s]", p.allowed_ips)[0] != str(free or top):
                out[i] = f"{LAST_MARK} AllowedIPs = {free or top}/32"
        return out

    # --------------------------------------------------------- запись
    def render(self) -> str:
        """Файл сервера правит и приложение: удаляя клиента, оно режет текст по «[» и выбрасывает кусок с его ключом, а нового дописывает в
        конец. Отключённый в таком куске — вместе с хвостом соседа: сосед оставался без ключа (сервер потом не запускался ни у кого), а
        новый — отключённым. Поэтому отключённые — первыми, и у блока есть конец со своей скобкой (Я6б.01–03)."""
        out = ["[Interface]"]
        out += [f"{k} = {v}" for k, v in self.iface]
        for k in sorted(self.commented, key=lambda x: PARAM_ORDER.index(x) if x in PARAM_ORDER else 99):
            out.append(f"# {k} = {self.commented[k]}")
        out.append("")
        peers = sorted(self.peers, key=lambda p: p.enabled) if self.shared else self.peers
        last = self._last_seen(peers)
        for i, p in enumerate(peers):
            lines = [("PublicKey", p.public_key)]
            if p.psk:
                lines.append(("PresharedKey", p.psk))
            if p.allowed_ips:               # пустую строку awg не берёт — вместе со всем файлом (Я6б.14)
                lines.append(("AllowedIPs", p.allowed_ips))
            lines += p.extra
            if p.enabled:
                out.append("[Peer]")
                out += [f"{k} = {v}" for k, v in lines]
            else:
                out.append(DISABLED_MARK)
                out.append("# [Peer]")
                out += [f"# {k} = {v}" for k, v in lines]
                out += [DISABLED_END] if self.shared else []
            out += [last[i], ""] if i in last else [""]
        return "\n".join(out)

    def same_interface(self, other: "ServerConf") -> bool:
        """Раздел [Interface] тот же (порт, подсеть, маскировка, ключ, PostUp/PostDown) — клиенты не в счёт."""
        return self.iface == other.iface and self.commented == other.commented

    def with_interface(self, other: "ServerConf") -> "ServerConf":
        """Этот конфиг с разделом [Interface] другого (клиенты — эти): возврат «последнего рабочего» у выключенного
        AmneziaWG (этап 2.3, часть 1г) — клиенты, добавленные, пока он был выключен, остаются.

        Подсеть сменили, и после этого добавили клиентов — остаётся новая подсеть (адрес и команды с её NAT), возвращаются порт и
        маскировка (Ч6.12): адреса клиентов — из новой, конфиги им розданы, с прежней подсетью VPN у них не заработал бы, а
        сменить её, пока клиенты есть, нельзя."""
        iface = list(other.iface)
        if not self.fits(other):
            keep = ("Address", *HOOK_KEYS)
            iface = [kv for kv in iface if kv[0] not in keep] + [kv for kv in self.iface if kv[0] in keep]
        return ServerConf(iface=iface, commented=dict(other.commented), peers=list(self.peers))

    def fits(self, other: "ServerConf") -> bool:
        """Помещаются ли клиенты этого конфига в подсеть другого: нет клиента из нынешней подсети, которому в той места нет."""
        mine, his = self.network, other.network
        if mine is None or his is None or mine.network == his.network:
            return True
        ips = [ipaddress.ip_address(p.ip) for p in self.peers if p.ip]
        return not any(ip in mine.network and ip not in his.network for ip in ips)

    def stripped(self) -> str:
        """То, что принимает `awg setconf/syncconf` (без ключей awg-quick и комментариев)."""
        out = ["[Interface]"]
        out += [f"{k} = {v}" for k, v in self.iface if k.lower() not in QUICK_ONLY]
        for p in self.peers:
            if not p.enabled:
                continue
            out.append("")
            out.append("[Peer]")
            out.append(f"PublicKey = {p.public_key}")
            if p.psk:
                out.append(f"PresharedKey = {p.psk}")
            if p.allowed_ips:
                out.append(f"AllowedIPs = {p.allowed_ips}")
            out += [f"{k} = {v}" for k, v in p.extra if k.lower() not in QUICK_ONLY]
        return "\n".join(out) + "\n"


def parse(text: str) -> ServerConf:
    sc = ServerConf()
    section = None
    peer: Peer | None = None
    lost: Peer | None = None
    disabled_block = False

    def close_peer():
        nonlocal peer, lost
        if peer and peer.public_key:
            sc.peers.append(peer)
        elif peer and lost and KEY_RE.match(lost.public_key):
            # «[Peer]» без ключа, а под ним всё закрыто решёткой: отключённый, у которого приложение отрезало начало (прежний вид, stale)
            sc.peers.append(lost)
        peer = lost = None

    for raw in (text or "").replace("\r", "").split("\n"):
        line = raw.strip()
        if not line:
            if disabled_block:
                close_peer()
                disabled_block = False
            continue
        if line == DISABLED_MARK:
            close_peer()
            disabled_block = True
            section = "disabled"
            continue
        if disabled_block:
            body, shut = line.lstrip("#").strip(), line.startswith("#")
            if shut and _bare(body) == "[Peer]":
                close_peer()
                peer = Peer(public_key="", enabled=False)
                continue
            if "=" in body and peer is not None:
                if not peer.public_key:             # без решётки — живой сосед: у него приложение отрезало «[Peer]» вместе с отключённым
                    peer.enabled = not shut
                _peer_kv(peer, *_key_value(body))
                continue
            close_peer()
            disabled_block = False
            # обычная строка после блока (и «[Peer]» нового клиента, которого приложение дописало вплотную) — разбираем ниже
        if line.startswith("[") and _bare(line).endswith("]"):       # «[Peer] # Anna» — тоже начало клиента, а не продолжение прошлого
            close_peer()
            section = _bare(line)[1:-1].strip().lower()
            if section == "peer":
                peer = Peer(public_key="")
            continue
        if line.startswith("#") or line.startswith(";"):
            m = re.match(r"^#\s*(I[1-5])\s*=\s*(.*)\Z", line)
            if m and section == "interface" and m.group(2).strip():
                sc.commented[m.group(1)] = m.group(2).strip()
            elif section == "peer" and "=" in line and not line.startswith(LAST_MARK):
                lost = lost or Peer(public_key="", enabled=False)
                _peer_kv(lost, *_key_value(line.lstrip("#; ")))
            continue
        if "=" not in line:
            continue
        k, v = _key_value(line)
        if section == "interface":
            if v == "":
                continue
            sc.iface.append((canon(k), v))
        elif section == "peer" and peer is not None:
            _peer_kv(peer, k, v)
    close_peer()
    return sc


def stale(text: str | None, sc: ServerConf) -> bool:
    """Файл сервера стоит переписать, не дожидаясь правки (Я6б.01): отключённые в нём ещё без конца блока (их так писала панель до 1.27.0), или
    приложение уже отрезало соседу ключ — с «[Peer]» без ключа сервер не запустится."""
    lines = [ln.strip() for ln in (text or "").replace("\r", "").split("\n")]
    return sc.shared and lines.count(DISABLED_MARK) > lines.count(DISABLED_END) or \
        sum(_bare(ln).lower() == "[peer]" for ln in lines) > sum(p.enabled for p in sc.peers)


RAW_KEYS = {"login", "password"}         # пользователи SOCKS5 (socksbox) — в файле того же вида, а «#» в пароле бывает


def _bare(line: str) -> str:
    """Строка без подписи в конце — так её читают awg и awg-quick."""
    return line.split("#", 1)[0].strip()


def _key_value(line: str) -> tuple[str, str]:
    """«Ключ = значение # подпись» → ключ и значение: с подписью порт читался нулём, а ключ и адрес клиента не совпадали ни с чем
    (Я6а.05)."""
    k, v = (x.strip() for x in line.split("=", 1))
    return k, v if k.lower() in RAW_KEYS else _bare(v)


def has_notes(text: str | None) -> bool:
    """Есть ли в файле сервера то, чего parse не знает, а render не напишет: подписи («### Client Anna», «… # Anna»), клиент, закрытый
    решётками. I1–I5 и клиенты, отключённые панелью, — тоже строки с решёткой, но они остаются."""
    off = False
    for line in (text or "").replace("\r", "").split("\n"):
        line = line.strip()
        if line == DISABLED_MARK or not line:
            off = bool(line)
            continue
        if off and line.startswith("#"):
            line = line.lstrip("#").strip()
        elif re.match(r"#\s*I[1-5]\s*=", line) or line.startswith(LAST_MARK):
            continue
        note = line[1:] if line[0] in "#;" else "" if line.split("=", 1)[0].strip().lower() in RAW_KEYS else line.partition("#")[2]
        if re.search(r"\w", note):
            return True
    return False


def _peer_kv(peer: Peer, k: str, v: str) -> None:
    kl = k.lower()
    if kl == "publickey":
        peer.public_key = v
    elif kl in ("presharedkey",):
        peer.psk = v
    elif kl == "allowedips":
        peer.allowed_ips = ", ".join(x for x in (peer.allowed_ips, v) if x)      # строк бывает несколько — awg их складывает (Я6а.02)
    else:
        peer.extra.append((canon(k), v))


# ======================================================================= параметры
def _rng(lo: int, hi: int) -> int:
    return lo + secrets.randbelow(hi - lo + 1)


def generate_params(header_protection: bool = True) -> dict[str, str]:
    """Новые параметры обфускации (по образцу установщика AmneziaVPN для AWG 3.1)."""
    if header_protection:
        return {
            "Jc": str(_rng(4, 6)), "Jmin": "10", "Jmax": "50",
            "S1": "12", "S2": "12", "S3": "12", "S4": "12",
            "H1": "1", "H2": "2", "H3": "3", "H4": "4",
            "I1": DEFAULT_I1,
            "HeaderProtectionKey": base64.b64encode(secrets.token_bytes(32)).decode(),
            "ContentPaddingAddition": "10-100",
            "RekeyAfterTime": "100-120", "RekeyTimeout": "3-7", "RejectAfterTime": "150-180",
            "KeepaliveTimeout": "5-15", "MaxHandshakeAttempts": "15-20",
            "RandomTrailers": "on", "DisableCookies": "on",
        }
    # без защиты заголовков: случайные непересекающиеся H и размеры S
    while True:
        s1, s2 = _rng(15, 150), _rng(15, 150)
        if s1 + 56 != s2:
            break
    hs = sorted(secrets.SystemRandom().sample(range(5, 2 ** 31 - 1), 4))
    return {"Jc": str(_rng(4, 6)), "Jmin": "10", "Jmax": "50", "S1": str(s1), "S2": str(s2),
            "S3": str(_rng(15, 64)), "S4": str(_rng(0, 32)),
            "H1": str(hs[0]), "H2": str(hs[1]), "H3": str(hs[2]), "H4": str(hs[3]),
            "I1": DEFAULT_I1}


def _parse_range(v: str) -> tuple[int, int] | None:
    v = v.strip()
    m = re.fullmatch(r"(\d{1,12})\s*(?:-\s*(\d{1,12}))?", v)
    if not m:
        return None
    a = int(m.group(1))
    b = int(m.group(2)) if m.group(2) else a
    return (a, b) if a <= b else None


def validate_params(p: dict[str, str], own: bool = True) -> dict[str, str]:
    """Проверяет и нормализует параметры. Пустое значение = параметр не задан. С вкладки приходят только изменённые, поэтому сверка двух
    параметров — по тем, что в p есть; целиком набор сверяется вместе с сохранённым (users.update_server), и там пустой значит для
    AmneziaWG вот что: Jmax и S1–S4 — 0, H1–H4 — 1, 2, 3, 4 (Я6а.01, 08). own=False — конфиг выхода, сервер чужой (Я4а.11): отказ только
    там, где не берёт ни модуль ядра, ни amneziawg-go (сверено с ними: стенд чата 4а, lab.py), и Jc больше 128 — предела самой AmneziaWG;
    наши правила для своего сервера — теги I1–I5, Jmax до 1280, S до 65000, сроки до 65535, разные размеры рукопожатия — не в счёт."""
    out: dict[str, str] = {}
    for k, v in p.items():
        k = canon(k)
        if k not in AWG_PARAMS:
            raise ServerConfError(Msg("srv.bad_param", key=k))
        v = str(v if v is not None else "").strip()
        if v == "":
            out[k] = ""
            continue
        kind = AWG_PARAMS[k][0]
        if kind == "int":
            if not (v.isascii() and v.isdigit()) or len(v) > 9 or int(v) > 65535:        # «²» — isdigit(), но не число; тысячи цифр int() не берёт
                raise ServerConfError(Msg("srv.bad_int", key=k))
            v = str(int(v))
            top = (INT_MAX if own else {"Jc": 128}).get(k, 65535)
            if int(v) > top:
                raise ServerConfError(Msg("srv.int_max", key=k, max=top))
        elif kind in ("range", "hrange"):
            r = _parse_range(v)
            limit = 2 ** 32 - 1 if kind == "hrange" or not own else 65535
            if not r or r[1] > limit:
                raise ServerConfError(Msg("srv.bad_range", key=k))
            v = f"{r[0]}-{r[1]}" if r[0] != r[1] else str(r[0])
        elif kind == "bool":
            if v.lower() not in AWG_BOOL + ("true", "false") * own:
                raise ServerConfError(Msg("srv.bad_bool", key=k))
            v = "on" if v.lower() in ("on", "true", "1") else "off"
        elif kind == "key":
            if not KEY_RE.match(v):         # и лишние биты последнего знака — нули: другого awg не берёт (Я6а.08)
                raise ServerConfError(Msg("srv.bad_key", key=k))
        elif kind == "text" and own:
            if "\n" in v or len(v) > 8000:
                raise ServerConfError(Msg("srv.bad_junk", key=k))
            v = " ".join(v.split())
            try:
                cps.size(v, k)          # только переносимые теги, чётный hex, не больше MTU
            except cps.CPSError as e:
                raise ServerConfError(e.msg) from None
        out[k] = v
    # связи между параметрами
    jmin, jmax = out.get("Jmin"), out.get("Jmax")
    if jmin and jmax is not None and int(jmin) > int(jmax or 0) and (own or int(jmax or 0)):      # Jmin без Jmax модуль ядра берёт
        raise ServerConfError(Msg("srv.jmin_jmax"))
    if own and jmax and int(jmax) > 1280:
        raise ServerConfError(Msg("srv.jmax_big"))
    s1, s2 = out.get("S1"), out.get("S2")
    if own and s1 and s2 and int(s1) + 56 == int(s2):
        raise ServerConfError(Msg("srv.s1_s2"))
    if out.get("HeaderProtectionKey"):
        for k in ("S1", "S2", "S3", "S4"):
            if k in out and int(out[k] or 0) < S_MIN:
                raise ServerConfError(Msg("srv.s_min", key=k, min=S_MIN))
    hr = [(_parse_range(out[k] or k[1]), k) for k in ("H1", "H2", "H3", "H4") if k in out]
    for i in range(len(hr)):
        for j in range(i + 1, len(hr)):
            (a, ka), (b, kb) = hr[i], hr[j]
            if a[0] <= b[1] and b[0] <= a[1]:
                raise ServerConfError(Msg("srv.h_overlap", a=ka, b=kb))
    return out


def server_side_changed(old: dict[str, str], new: dict[str, str]) -> bool:
    return any(old.get(k, "") != new.get(k, "") for k, (_, side) in AWG_PARAMS.items()
               if side == "server")


def protocol_version(params: dict[str, str]) -> str:
    keys = {k.lower() for k in params}
    if keys & {"headerprotectionkey", "contentpaddingaddition", "rekeyaftertime",
               "randomtrailers", "disablecookies"}:
        return "3.1"
    if keys & {"s3", "s4", "i1", "i2", "i3", "i4", "i5"}:
        return "2"
    if keys & {"jc", "s1", "h1"}:
        return "1.5"
    return ""


# ================================================================ клиентский конфиг
@dataclass
class ClientProfile:
    """Общие настройки, которые получают клиенты."""
    host: str
    port: int
    server_pub: str
    dns: list[str]
    mtu: int = 1376
    keepalive: str = "25"


LINE_BREAKS = ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def _one_line(prof: ClientProfile, peer: Peer, priv: str, params: dict[str, str]) -> None:
    """Каждое значение конфига клиента — одна строка. Перевод строки в адресе сервера (или в другом
    поле) дописал бы в конфиг свои строки, например `[Interface]` + `PostUp = …`, а awg-quick и
    wg-quick выполняют PostUp от root на устройстве клиента. Такой конфиг не выдаём."""
    if len(prof.host.splitlines()) > 1 or prof.host.endswith(LINE_BREAKS):
        raise ServerConfError(Msg("srv.bad_host"))
    vals = [priv, prof.server_pub, peer.psk, peer.allowed_ips, prof.keepalive, *prof.dns, *params.values()]
    # не только \n и \r: str.splitlines (и программы, что разбирают конфиг так же) делят и по \v, \f, \x1c–\x1e,
    # \x85, U+2028, U+2029 — такой знак в I1 из резервной копии дал бы клиентам лишние строки конфига
    if any(isinstance(v, str) and any(c in v for c in LINE_BREAKS) for v in vals):
        raise ServerConfError(Msg("err.bad_value"))


def url_host(host: str, brackets: bool = True) -> str:
    """Адрес сервера в ссылке или конфиге клиента — одна функция на все такие места (правило «готово к IPv6», этап 2.4):
    адрес IPv6 — в квадратных скобках (`[addr]:port` — Endpoint конфига, socks5://), где адрес и порт — отдельные поля
    (tg://socks) — brackets=False, без скобок; уже в скобках — так же. Имя и IPv4 — как есть."""
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        v6 = ipaddress.ip_address(h.split("%", 1)[0]).version == 6
    except ValueError:
        v6 = False
    return f"[{h}]" if v6 and brackets else h


def client_conf(sc: ServerConf, prof: ClientProfile, peer: Peer, priv: str,
                override: dict[str, str] | None = None, listen: int = 0) -> str:
    """override — свои параметры клиента поверх серверных (I1–I5; пустое значение — убрать). listen — сервер звонит клиенту сам
    (сторона B обратного выхода, этап 3.1, часть 6б): у клиента ListenPort — порт, на который звонят, и нет Endpoint (такой конфиг и
    есть обратный выход панели A, PR #71)."""
    params = {**sc.params(), **(override or {})}
    _one_line(prof, peer, priv, params)
    lines = ["[Interface]", f"Address = {peer.ip}/32"]
    if prof.dns:
        lines.append("DNS = " + ", ".join(prof.dns))
    lines.append(f"PrivateKey = {priv}")
    if listen:
        lines.append(f"ListenPort = {int(listen)}")
    if prof.mtu:
        lines.append(f"MTU = {prof.mtu}")
    for k in PARAM_ORDER:
        if params.get(k):
            lines.append(f"{k} = {params[k]}")
    lines += ["", "[Peer]", f"PublicKey = {prof.server_pub}"]
    if peer.psk:
        lines.append(f"PresharedKey = {peer.psk}")
    lines.append("AllowedIPs = 0.0.0.0/0, ::/0")
    if not listen:
        lines.append(f"Endpoint = {url_host(prof.host)}:{prof.port}")
    lines += [f"PersistentKeepalive = {prof.keepalive}", ""]
    return "\n".join(lines)


DIAL_KEEPALIVE = "25"       # сервер, который звонит клиенту сам: держит открытым свой NAT (Docker, роутер) и дорогу к клиенту


def dial_extra(p: Peer, endpoint: str) -> list[tuple[str, str]]:
    """Строки клиента в конфиге сервера, который звонит ему сам: Endpoint (адрес, а не имя — `setconf` с именем при загрузке без DNS
    не поднял бы сервер целиком) и PersistentKeepalive. endpoint "" — имя ещё не разобрано: прежний Endpoint остаётся. Свои строки
    человека у этого клиента заменяются: этим местом теперь ведает панель."""
    ep = endpoint or dict(p.extra).get("Endpoint", "")
    return ([("Endpoint", ep)] if ep else []) + [("PersistentKeepalive", DIAL_KEEPALIVE)] + \
        [kv for kv in p.extra if kv[0] not in PEER_EXTRA]


def undial_extra(p: Peer) -> list[tuple[str, str]]:
    """Звонить сам больше не нужно: строки панели прочь (клиент звонит серверу, как все)."""
    return [kv for kv in p.extra if kv[0] not in PEER_EXTRA]


def default_keepalive(params: dict[str, str]) -> str:
    return "25-35" if protocol_version(params) == "3.1" else "25"


def vpn_link(sc: ServerConf, prof: ClientProfile, peer: Peer, priv: str, conf: str,
             description: str, override: dict[str, str] | None = None) -> str:
    """Ссылка vpn:// для импорта в приложение AmneziaVPN."""
    params = {k: v for k, v in {**sc.params(), **(override or {})}.items() if v}
    _one_line(prof, peer, priv, params)
    net = sc.network
    client = {
        "config": conf, "hostName": prof.host, "port": prof.port, "client_ip": peer.ip,
        "client_priv_key": priv, "client_pub_key": peer.public_key,
        "server_pub_key": prof.server_pub, "psk_key": peer.psk, "clientId": peer.public_key,
        "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keep_alive": prof.keepalive,
        "mtu": str(prof.mtu), **params,
    }
    awg = {"port": str(prof.port), "transport_proto": "udp",
           "protocol_version": protocol_version(params) or "1.5",
           "subnet_address": str(net.network.network_address) if net else "10.8.1.0",
           "subnet_cidr": str(net.network.prefixlen) if net else "24",
           **params,
           "last_config": json.dumps(client, ensure_ascii=False, separators=(",", ":"))}
    doc = {"format_version": 1, "description": description, "hostName": prof.host,
           "containers": [{"container": "amnezia-awg2", "awg": awg}],
           "defaultContainer": "amnezia-awg2"}
    if prof.dns:
        doc["dns1"] = prof.dns[0]
        if len(prof.dns) > 1:
            doc["dns2"] = prof.dns[1]
    raw = json.dumps(doc, ensure_ascii=False, indent=4).encode()
    packed = struct.pack(">I", len(raw)) + zlib.compress(raw, 8)  # как qCompress
    return "vpn://" + base64.urlsafe_b64encode(packed).decode().rstrip("=")


# ==================================================================== clientsTable
def amnezia_date() -> str:
    return time.strftime("%a %b %-d %H:%M:%S %Y")


def _clients_table(raw: str | None) -> tuple[list[dict], bool]:
    """→ (строки, файл был в порядке). Неожиданный вид (null, число, строка у записи вместо объекта — ручная правка,
    чужой скрипт, правленая копия) — как битый файл: строки, что можно понять, имена у непонятных пустые. Раньше разбор
    падал, панель теряла список клиентов, а после перезапуска — и их личные настройки: клиент со своим выходом шёл
    напрямую с адреса сервера (Л10.07)."""
    if not raw:
        return [], True
    try:
        data = json.loads(raw)
    except ValueError:
        return [], False
    if isinstance(data, dict):  # старый формат
        data = [{"clientId": k, "userData": v} for k, v in data.items()]
    if not isinstance(data, list):
        return [], False
    rows, ok = [], True
    for c in data:
        if not (isinstance(c, dict) and isinstance(c.get("clientId"), str) and c["clientId"]):
            ok = False
            continue
        if not isinstance(c.get("userData", {}), dict):
            c, ok = {**c, "userData": {}}, False
        rows.append(c)
    return rows, ok


def parse_clients_table(raw: str | None) -> list[dict]:
    return _clients_table(raw)[0]


def clients_table_odd(raw: str | None) -> bool:
    """Файл есть, но панель поняла его не целиком: перед перезаписью его копия кладётся рядом (Л4.10)."""
    return not _clients_table(raw)[1]


def render_clients_table(rows: list[dict]) -> str:
    return json.dumps(rows, ensure_ascii=False, indent=4)


# ======================================================================== новый сервер
def new_server(priv: str, port: int, subnet: str, params: dict[str, str], wan_masq: bool = True,
               amnezia_style: bool = False) -> ServerConf:
    """amnezia_style — как создаёт AmneziaVPN: Address = адрес сети (10.8.1.0/24), NAT в start.sh."""
    net = ipaddress.ip_interface(subnet)
    if net.version != 4 or net.network.prefixlen > 29:
        raise ServerConfError(Msg("srv.bad_subnet"))
    if amnezia_style:
        addr = str(net.network)
        wan_masq = False
    else:
        addr = f"{next(net.network.hosts())}/{net.network.prefixlen}"
    sc = ServerConf()
    sc.iface = [("PrivateKey", priv), ("Address", addr), ("ListenPort", str(port))]
    for k, v in params.items():
        sc.set(k, v)
    if wan_masq:
        up, down = nat_hooks(str(net.network))
        sc.iface += [("PostUp", up), ("PostDown", down)]
    return sc


HOOK_KEYS = ("PreUp", "PostUp", "PreDown", "PostDown")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*\Z")
PEER_EXTRA = {"Endpoint", "PersistentKeepalive"}     # что ещё бывает у клиента в конфиге сервера


def drop_save_config(sc: "ServerConf") -> bool:
    """SaveConfig = true (так ставят многие руководства) на хосте: awg-quick при каждой остановке переписывает файл тем,
    что работает в интерфейсе, — пропадали выключенные клиенты (они только в файле), I1–I5 (комментарии) и смена порта и
    параметров (Л4.01). Конфиг хранит панель: строка убирается. → убрана ли."""
    if not isinstance(getattr(sc, "iface", None), list) or \
            not any(k == "SaveConfig" and v.strip().lower() == "true" for k, v in sc.iface):
        return False
    sc.iface = [(k, v) for k, v in sc.iface if k != "SaveConfig"]
    return True


def plain_text_ok(text: str) -> bool:
    """В строках файла, которые читаются (без комментариев), нет управляющих и невидимых знаков: bash выбрасывает NUL
    («Post\\0Up» для него — PostUp), перевод строки другого вида разрезал бы строку. Одна проверка у файлов серверов из
    копии (foreign_ok) и у файла входа SOCKS5 (api/backup.clean_socks_files, этап 2.4, часть 4в)."""
    live = "".join(ln.split("#", 1)[0] for ln in text.split("\n"))
    return not any(c not in "\t\r" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in live)


def foreign_ok(text: str, sc: ServerConf) -> bool:
    """Чужой конфиг сервера (резервная копия): то, что awg-quick прочтёт не так, как parse, — отказ. bash
    выбрасывает NUL («Post\\0Up» для него — PostUp, и safe_hooks его не узнал бы), а строка «[Interface] = x» в
    разделе клиента снова открывает раздел сервера, и PostUp после неё выполнился бы от root. Поэтому: никаких
    управляющих и невидимых символов, имена ключей — только латиница и цифры. У клиентов остаются только
    известные поля (sc меняется). Комментарии не проверяются: awg-quick их не читает, а в них бывают имена
    с эмодзи."""
    if not plain_text_ok(text):
        return False
    if not all(NAME_RE.match(k) for k, _ in sc.iface):
        return False
    for p in sc.peers:
        if not all(NAME_RE.match(k) for k, _ in p.extra):
            return False
        p.extra = [(k, v) for k, v in p.extra if k in PEER_EXTRA]
    return True


WAN = "$(ip -4 route show default | awk '{print $5; exit}')"


def nat_hooks(cidr: str) -> tuple[str, str]:
    """PostUp/PostDown сервера на хосте: пересылка и NAT подсети клиентов."""
    wan = WAN
    up = ("sysctl -qw net.ipv4.ip_forward=1; "
          "iptables -I FORWARD -i %i -j ACCEPT; "
          "iptables -I FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "
          f"iptables -t nat -A POSTROUTING -s {cidr} -o {wan} -j MASQUERADE; true")
    down = ("iptables -D FORWARD -i %i -j ACCEPT; "
            "iptables -D FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; "
            f"iptables -t nat -D POSTROUTING -s {cidr} -o {wan} -j MASQUERADE; true")
    return up, down


def retarget_nat(sc: ServerConf, old_cidr: str, new_cidr: str) -> bool:
    """Подсеть сервера на хосте сменилась: NAT в PostUp/PostDown — на новую подсеть.
    True — в хуках была старая подсеть (её правило MASQUERADE нужно убрать вручную:
    awg-quick down при перезапуске читает уже новый файл). Строк PostUp бывает много: руководства пишут
    каждую команду своей, и NAT обычно не в первой (Я6а.09)."""
    was, now = f"-s {old_cidr} ", f"-s {new_cidr} "
    hit = any(k in HOOK_KEYS and was in v for k, v in sc.iface)
    sc.iface = [(k, v.replace(was, now) if k in HOOK_KEYS else v) for k, v in sc.iface]
    return hit


def _shell_parts(text: str) -> list[str]:
    """Команды строки оболочки: по «;», «&&», «||» и переводу строки — вне кавычек и вне $( … ) (awk '{…; exit}' внутри
    подстановки адреса WAN — не граница). Скобки ( … ) вокруг нескольких команд — тоже граница, а не часть первой и последней из
    них (Я1б.15): `(iptables …; iptables …) 2>&1 | logger` — две команды, что за скобкой — отдельно."""
    out, cur, q, depth, i = [], [], "", 0, 0
    while i < len(text):
        c = text[i]
        if q:
            if c == q:
                q = ""
        elif c in "'\"":
            q = c
        elif text.startswith("$(", i):
            depth += 1
            cur.append("$(")
            i += 2
            continue
        elif depth and c in "()":
            depth += 1 if c == "(" else -1
        elif depth == 0 and (c in ";\n()" or text.startswith("&&", i) or text.startswith("||", i)):
            out.append("".join(cur).strip())
            cur = []
            i += 2 if c in "&|" else 1
            continue
        cur.append(c)
        i += 1
    out.append("".join(cur).strip())
    return [x for x in out if x]


_HOOK_ADD = re.compile(r"^((?:\S*/)?ip6?tables\s(?:.*?\s)?)(-A|--append|-I|--insert)(\s+\S+)(\s+\d+)?(?=\s)")


def hook_rules(sc: "ServerConf", iface: str) -> list[tuple[str, str]]:
    """Правила iptables и ip6tables из PostUp сервера на хосте (NAT «Напрямую», пересылка) → [(добавить, проверить)] — команды
    оболочки, как их выполняет awg-quick (в NAT панели адрес WAN — подстановкой). Их ставит только awg-quick up, и после
    сброса всех правил на хосте (служба nftables, `nft flush ruleset`) «Напрямую» не работало, пока сервер не
    перезапустят (Л1.05). Только iptables/ip6tables с -A или -I; проверка — та же команда с -C."""
    out = []
    # все строки PostUp по порядку, как их выполняет awg-quick: wireguard-install и руководства пишут каждую команду своей
    # строкой, и NAT обычно не в первой (Т5); ServerConf.get дал бы только первую
    up = " ; ".join(v for k, v in sc.iface if k == "PostUp")
    for part in _shell_parts(up.replace("%i", iface)):
        part = re.sub(r"^(?:\{\s+)+", "", part)          # { …; …; } — те же команды подряд
        m = _HOOK_ADD.match(part)
        if m:
            out.append((part, part[:m.start(2)] + "-C" + m.group(3) + part[m.end():]))
    return out


def drop_nat_cmd(cidr: str) -> str:
    """Убрать правило MASQUERADE старой подсети (как в nat_hooks)."""
    return f"iptables -t nat -D POSTROUTING -s {cidr} -o {WAN} -j MASQUERADE; true"


def safe_hooks(sc: ServerConf, host_mode: bool) -> None:
    """Команды PreUp/PostUp/… из чужого файла (резервной копии) не выполняем: awg-quick
    запускает их от root. На хосте ставим стандартный NAT панели, в контейнере — ничего
    (NAT там делает start.sh)."""
    sc.iface = [(k, v) for k, v in sc.iface if k not in HOOK_KEYS]
    net = sc.network
    if host_mode and net:
        up, down = nat_hooks(str(net.network))
        sc.iface += [("PostUp", up), ("PostDown", down)]


@functools.lru_cache(maxsize=8)
def port_of(text: str) -> int:
    """Порт по тексту конфига сервера: присмотр спрашивает его каждый проход (HostTarget.own_port)."""
    return parse(text).port


@functools.lru_cache(maxsize=8)
def network_of(text: str) -> str | None:
    """Подсеть клиентов по тексту конфига сервера. Проход спрашивает её два десятка раз ради одной строки, а разбор тысячи клиентов —
    миллисекунды: на слабом сервере правка действовала через секунду (Я12.04). Помнится текст, а не файл: сменился — ответ новый."""
    net = parse(text).network
    return str(net.network) if net else None
