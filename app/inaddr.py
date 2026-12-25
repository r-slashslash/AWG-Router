"""Входящие адреса этого сервера со своим портом и адреса пересыльщиков (#58; этап 4 выпуска 1.27.0).

Что выбрал человек — settings[KEY]: {адрес: {"awg": порт, "wg": порт, "relay": true}}, рядом с «Дополнительными входящими адресами»
(extra_hosts остаётся списком строк: прежний выпуск читает его как есть). Нет порта — порт сервера протокола; relay — «Это другой сервер
(пересылка)»: панель только пишет адрес и порт в конфиги, в систему его не ставит и ничего на нём не открывает.

Что стоит в системе — таблица хоста TABLE (в обоих режимах; ставит её проход, Engine._sync_in):
  * свой порт: (адрес, порт) → порт сервера. Режим контейнера — сразу во вход (Docker на этот порт ничего не публиковал), режим хоста — на
    главный адрес: amneziawg-go отвечает с адреса, который ядро выбирает само (подводный камень 71), а перенаправленному ответ
    возвращается по записи соединения — с того адреса, куда позвонили;
  * «на главный» — только тем, кому сервер ответил бы через интернет (fib saddr oifname WAN: дорога с того адреса, куда позвонили, и ip rule
    второго провайдера её меняет). Без условия перестал бы работать второй провайдер у ядра и внутренняя сеть у amneziawg-go; остальным — тот
    же адрес, меняется только порт;
  * адрес без своего порта — такое же «на главный», только когда сервер на хосте работает на amneziawg-go; порт обратного выхода — при любом
    движке и в обоих режимах (его сокет — в сети хоста);
  * обратный выход, которому выбрали, на какой адрес звонит его сервер: первый стук туда после перезагрузки уходит с этого же адреса (snat).

Приоритет — раньше Docker (dstnat): первое правило nat решает. Файрвол отдельно не открывать: пакет до него доходит уже на порт сервера.
Каждое правило — с пометкой (entry): по ней узнают, что стоит в ядре, ворота порта (system.gate_close) и уборка записей соединений."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
from typing import NamedTuple

from . import config, protos

log = logging.getLogger("awgr.inaddr")

KEY = "in_ports"
RELAY = "relay"
TABLE = "awgr_in"
PRIO, PRIO_OUT = -105, 95       # раньше Docker и всего, что стоит на dstnat и srcnat
ANY = "*"                       # любой адрес этого сервера: домен без «пересылки», внешний адрес облака
GO, EXIT = "go", "exit"         # чьё правило, кроме протоколов: порт сервера на amneziawg-go; порт обратного выхода
CTFLUSH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ctflush.py")


# ------------------------------------------------------------------ что выбрал человек
def recs(st: dict) -> dict:
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    return s[KEY] if isinstance(s.get(KEY), dict) else {}


def rec(st: dict, host) -> dict:
    r = recs(st).get(host) if isinstance(host, str) else None
    return r if isinstance(r, dict) else {}


def relay(st: dict, host) -> bool:
    """«Это другой сервер (пересылка)»."""
    return rec(st, host).get(RELAY) is True


def port(st: dict, host, proto: str) -> int | None:
    """Свой порт протокола у этого адреса; None — порт сервера."""
    v = rec(st, host).get(proto) if proto in protos.CONFIGS else None
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v < 65536 else None


def listed(st: dict, proto: str) -> list[str]:
    v = protos.get(st, proto, "extra_hosts")
    return [h for h in v if isinstance(h, str)] if isinstance(v, list) else []


def own_ports(st: dict) -> list[tuple[str, int, str]]:
    """[(адрес, порт, протокол)] — порты, которые этот сервер ведёт сам (у пересылки порт — на другом сервере)."""
    return [(h, p, proto) for proto in protos.CONFIGS for h in listed(st, proto)
            if not relay(st, h) and (p := port(st, h, proto))]


def taken(st: dict) -> dict[int, frozenset]:
    """{порт: чьи протоколы} — для общей проверки портов (wginput.OWN_PORTS): порт сервера другого протокола и обратного выхода им быть
    не может, иначе правило забирало бы у них этот порт."""
    out: dict[int, set] = {}
    for _, p, proto in own_ports(st):
        out.setdefault(p, set()).add(proto)
    return {p: frozenset(who) for p, who in out.items()}


def call_hosts(st: dict) -> list[str]:
    """Адреса этого сервера, на которые может звонить сервер обратного выхода: входящие всех протоколов, кроме пересылки."""
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    out = [s.get("public_host") or config.PUBLIC_HOST, *(x for p in protos.PROTOS for x in (protos.get(st, p, "client_host"), *listed(st, p)))]
    return [h for h in dict.fromkeys(out) if h and not relay(st, h)]


def tidy(st: dict) -> bool:
    """После правки адресов (внутри Store.mutate), при запуске и из копии: порт протокола, у которого этого адреса больше нет, и пустая запись —
    прочь; сервер обратного выхода, звонивший на адрес, которого здесь больше нет, — на основной. Прежний выпуск этих записей не знает и,
    убирая адрес, их не трогает. → поменялось ли."""
    changed = False
    s = st.get("settings")
    if isinstance(s, dict) and KEY in s:
        keep = {}
        for h in recs(st):
            at = [p for p in protos.PROTOS if h in listed(st, p)]
            got = {p: port(st, h, p) for p in protos.CONFIGS if p in at and port(st, h, p)}
            if at and relay(st, h):
                got[RELAY] = True
            if got:
                keep[h] = got
        changed = keep != s[KEY]
        s[KEY] = keep
        if not keep:
            s.pop(KEY)
    ok = None
    for u in st.get("upstreams") or ():
        if isinstance(u, dict) and "call" in u:
            ok = call_hosts(st) if ok is None else ok
            if u["call"] not in ok:
                u.pop("call")
                changed = True
    return changed


def family(host: str) -> int:
    """4 | 6 — адрес; 0 — домен. Одна проверка на оба вида адресов («готово к IPv6»)."""
    try:
        return ipaddress.ip_address(host).version
    except ValueError:
        return 0


# ------------------------------------------------------------------ таблица
class Entry(NamedTuple):
    who: str                    # awg | wg | GO | EXIT
    addr: str                   # адрес, ANY или «!адрес» — любой адрес этого сервера, кроме него
    port: int                   # куда звонят
    to: int                     # порт сервера
    dest: str = "-"             # адрес входа (режим контейнера); «-» — сервер в сети хоста


_NOTE = re.compile(r'comment "(awg|wg|go|exit) (\S+) (\d+) (\d+) (\S+)"')
_CALL = re.compile(r'comment "call (\S+) (\d+) (\S+)"')


def parse(listing: str) -> set[Entry]:
    """Что стоит в ядре — по пометкам правил."""
    return {Entry(w, a, int(p), int(to), d) for w, a, p, to, d in _NOTE.findall(listing or "")}


def called(listing: str) -> set[tuple[str, int, str]]:
    """{(главный адрес, порт обратного выхода, с какого адреса он стучится)} — что стоит в ядре, по пометкам."""
    return {(m, int(p), a) for m, p, a in _CALL.findall(listing or "")}


def _match(e: Entry) -> str:
    """Кому звонят. IPv4: у 1.28.0 рядом встанет такая же строка с ip6 (таблица — сразу inet)."""
    at = "" if e.addr == ANY else f"ip daddr != {e.addr[1:]} " if e.addr.startswith("!") else f"ip daddr {e.addr} "
    return f"meta nfproto ipv4 {at}udp dport {e.port} fib daddr type local"


def _lines(e: Entry, wan: str, main: str) -> list[str]:
    note = f'comment "{e.who} {e.addr} {e.port} {e.to} {e.dest}"'
    m = _match(e)
    if e.dest != "-":
        return [f"{m} dnat ip to {e.dest}:{e.to} {note}"]
    via = f'{m} fib saddr oifname "{wan}" dnat ip to {main}'
    if e.addr.startswith("!"):
        return [f"{via} {note}"]                        # порт тот же, меняется только адрес
    # «dnat to :порт» в таблице inet старый nft (0.9.3, 0.9.8) не ставит: названному адресу — он же, любому — redirect
    same = f"{m} redirect to :{e.to}" if e.addr == ANY else f"{m} dnat ip to {e.addr}:{e.to}"
    return [f"{same} {note}"] if e.addr == main else [f"{via}:{e.to} {note}", f"{same} {note}"]


def table(entries, wan: str, main: str, skip=(), calls=()) -> str:
    """Текст таблицы. skip — интерфейсы клиентов на хосте (их пакеты к этому серверу — не звонок); calls — [(порт обратного выхода, адрес,
    на который звонит его сервер)]."""
    # названные адреса — раньше «любого»; чей порт, спорить некому: одна пара «адрес, порт» — у одного протокола (users.in_ports)
    out = [ln for e in sorted(entries, key=lambda e: (e.addr == ANY, e.addr.startswith("!"), e)) for ln in _lines(e, wan, main)]
    if skip and out:
        out.insert(0, "iifname { %s } return" % ", ".join(f'"{i}"' for i in sorted(set(skip))))
    text = f"table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n"
    if out:
        text += "\tchain c_in {\n\t\ttype nat hook prerouting priority %d; policy accept;\n%s\t}\n" % (PRIO, "".join(f"\t\t{x}\n" for x in out))
    if calls:
        text += "\tchain c_call {\n\t\ttype nat hook postrouting priority %d; policy accept;\n%s\t}\n" % (PRIO_OUT, "".join(
            f'\t\toifname "{wan}" ip saddr {main} udp sport {p} snat ip to {a} comment "call {main} {p} {a}"\n' for p, a in sorted(calls)))
    return text + "}\n"


def _nft(args: list[str], text: str | None = None, check: bool = False):
    from . import routernet
    return routernet._host_nft(args, text, check)


def listing() -> str:
    """Таблица, как она стоит в ядре ("" — её нет)."""
    p = _nft(["list", "table", "inet", TABLE])
    return (p.stdout or "") if p.returncode == 0 else ""


def standing() -> set[Entry]:
    try:
        return parse(listing())
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("ports of incoming addresses: %s", e)
        return set()


def put(text: str) -> None:
    _nft(["-f", "-"], text, check=True)


def take_off() -> set[Entry]:
    """Таблица и записи соединений, которые она завела, — прочь (открытое соединение живёт записью и без правила). → что стояло."""
    text = listing()
    if not text:
        return set()
    _nft(["delete", "table", "inet", TABLE], check=True)
    was = parse(text)
    flush(was, local_v4())
    flush_knocks({(m, p) for m, p, _ in called(text)})
    return was


def drop() -> list[str]:
    """Панель уходит: откат, удаление, другой режим. → что сделано, строками."""
    try:
        return ["the own ports of incoming addresses are closed"] if take_off() else []
    except Exception as e:  # noqa: BLE001 — уход идёт дальше: без панели правило ведёт только на порт сервера
        return [f"the own ports of incoming addresses could not be closed: {e}"]


# ------------------------------------------------------------------ ворота и записи соединений
def gate_lines(ports) -> dict[int, list[str]]:
    """{порт сервера: [условия]} — свои порты, ведущие на закрытые порты серверов: ворота стоят раньше перенаправления (raw), и порт, на
    который звонят, закрывать вместе с портом сервера."""
    want = {int(p) for p in ports or ()}
    out: dict[int, list[str]] = {}
    for e in sorted(parse(listing())) if want else ():      # nft не ответил — отказ и у ворот, а не «своих портов нет»
        if e.who in protos.CONFIGS and e.to in want and e.port != e.to:
            out.setdefault(e.to, []).append(_match(e))
    return out


def local_v4() -> list[str]:
    """IPv4 этого сервера (сеть хоста), кроме 127.0.0.0/8."""
    from . import system
    p = system.run(["nsenter", "-t", "1", "-n", "--", "ip", "-j", "-4", "addr", "show"], check=False, timeout=10)
    try:
        return [a["local"] for x in json.loads(p.stdout or "[]") for a in x.get("addr_info") or ()
                if a.get("local") and not a["local"].startswith("127.")]
    except (ValueError, TypeError, KeyError, AttributeError):
        return []


def pairs(entries, addrs) -> list[list]:
    """(адрес, порт), чьи записи соединений правило меняет: «любой адрес» — каждый адрес сервера."""
    out = set()
    for e in entries:
        at = [e.addr] if e.addr[0] not in (ANY, "!") else [a for a in addrs if a != e.addr[1:]]
        out |= {(a, e.port) for a in at}
    return [list(x) for x in sorted(out)]


def flush(entries, addrs) -> int:
    """Записи соединений к этим адресам и портам — прочь. NAT ядро решает один раз на соединение: кто стучался раньше правила, не увидит его,
    пока стучится (стенд: 45 с без связи, после уборки — 3 с), а открытое соединение не заметит, что правила больше нет."""
    return _ctflush("to", pairs(entries, addrs))


def flush_knocks(pairs) -> int:
    """Записи соединений, которые обратный выход начал сам — (адрес, порт) на этом сервере: адрес, с которого он стучится, ядро выбрало с первым
    пакетом. После перезагрузки туннель встаёт раньше таблицы, и без этого он стучался бы с главного адреса, пока не бросит, — а у
    его сервера открыт путь только тому адресу, на который звонил он сам."""
    return _ctflush("from", [list(x) for x in sorted(pairs)])


def _ctflush(way: str, todo: list[list]) -> int:
    if not todo:
        return 0
    from . import system
    try:
        p = system.run(["nsenter", "-t", "1", "-n", "--", "python3", CTFLUSH], input=json.dumps({way: todo}), check=False, timeout=60)
        return int(json.loads(p.stdout or "{}").get("deleted") or 0)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError) as e:
        log.warning("connection records of incoming addresses: %s", e)
        return 0
