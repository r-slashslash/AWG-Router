"""Генерация набора правил nftables (чистая функция, легко тестировать).

Логика для пакета, пришедшего от клиента сервера (iif = wg0/awg0):
  1. локальные/приватные адреса — не трогаем (идут как обычно);
  2. IP клиента ищется в карте clients → цепочка его личной политики,
     иначе — глобальная политика;
  3. политика проверяет правила по порядку (ip daddr @список → выход),
     затем выход по умолчанию;
  4. выход = метка fwmark → ip rule → отдельная таблица маршрутизации
     с маршрутом в нужный туннель (или без метки = напрямую через eth0).
"""
from __future__ import annotations

import ipaddress
import itertools
import re

from . import config

LOCAL_NETS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
]


# Сеть link-local: в облаках там служебный адрес 169.254.169.254 (данные сервера, у AWS — и ключи доступа к
# облаку). Клиентам VPN он не нужен, а маршрутизаторы такие адреса и так не пересылают (RFC 3927)
LINK_LOCAL = "169.254.0.0/16"
# служебный адрес Alibaba Cloud (данные сервера и ключи роли RAM): он в 100.64.0.0/10, а не в link-local
CLOUD_META = "100.100.100.200"
# служебный адрес Azure (WireServer: сертификаты и защищённые настройки машины): на самой машине его закрывает агент
# Azure для всех, кроме root, но пересылаемые пакеты клиентов VPN этих правил не видят (Л1.07)
AZURE_WIRE = "168.63.129.16"
CLOUD_ADDRS = (CLOUD_META, AZURE_WIRE)

ACCT_TABLE = "awgr_acct"
ACCT_VER = 1


def ifaces(wg_iface) -> list[str]:
    """Интерфейсы клиентов: одна строка (интерфейс сервера, связь маршрутизатора) или список (режим хоста с 1.27.0, этап
    2.2: awg0 и awgw0 — сервер AmneziaWG и сервер WireGuard на самом хосте)."""
    return [wg_iface] if isinstance(wg_iface, str) else list(dict.fromkeys(wg_iface))


def ifm(wg_iface) -> str:
    """Интерфейсы клиентов для `iifname`/`oifname`: один — "awg0" (текст как до 1.27.0: хэш набора у людей не меняется),
    несколько — анонимный набор { "awg0", "awgw0" }."""
    names = ifaces(wg_iface)
    return f'"{names[0]}"' if len(names) == 1 else "{ " + ", ".join(f'"{n}"' for n in names) + " }"


def shut_rules(who: list[str]) -> str:
    """Клиенты (условия nft: интерфейс, в маршрутизаторе — и подсеть) закрыты до следующего набора правил (Engine.shut): строки в начало
    c_prerouting стоящего набора — раньше DNS, посредника и пересылки; наборы меняются целиком, и следующий их снимает. К самому серверу
    и в частные сети — как всегда (там и панель), кроме DNS: он спросил бы имя дорогой, которой у клиента нет."""
    return "".join(f"insert rule ip {config.NFT_TABLE} c_prerouting {w} {x} drop\n"
                   for w in who for x in ("ip daddr != @local4", "udp dport 53", "tcp dport 53"))


def ifkey(wg_iface) -> str:
    """Интерфейсы клиентов в метке таблиц учёта: один — его имя, как раньше; несколько — через запятую (стало два — таблица
    учёта пересоздаётся один раз, со свежими счётчиками)."""
    return ",".join(ifaces(wg_iface))


def acct_marker(wg_iface) -> str:
    """Метка в комментарии правила: по ней видно, что таблица учёта наша и актуальна."""
    return f"awgr-acct {ACCT_VER} {ifkey(wg_iface)}"


def acct_ruleset(wg_iface) -> str:
    """Отдельная таблица учёта трафика по выходам.

    Только считает: никаких меток, маршрутов и запретов, поэтому на маршрутизацию не
    влияет. Основная таблица пересоздаётся при каждом изменении правил, а эта — только
    когда её нет (иначе счётчики обнулялись бы). Ключ — адрес клиента и «другой»
    интерфейс пакета: awgrN — выход N, всё остальное — напрямую. Цепочка стоит после
    c_forward, поэтому заблокированный трафик (reject там) сюда не доходит.
    Счётчик задан в правиле, а не в наборе: так работает и на ядрах до 5.11."""
    T = ACCT_TABLE
    w = ifm(wg_iface)
    sets = "".join(f"""\tset {name} {{
\t\ttype ipv4_addr . ifname
\t\tsize 65535
\t\tflags dynamic
\t}}
""" for name in ("up", "down"))
    return f"""table ip {T}
delete table ip {T}
table ip {T} {{
{sets}\tchain c_acct {{
\t\ttype filter hook forward priority filter + 10; policy accept;
\t\tiifname {w} oifname != {w} update @up {{ ip saddr . oifname counter }} comment "{acct_marker(wg_iface)}"
\t\toifname {w} iifname != {w} update @down {{ ip daddr . iifname counter }}
\t}}
}}
"""


def acct_sox_marker(wg_iface) -> str:
    return f"awgr-acct-sox {ACCT_VER} {ifkey(wg_iface)}"


# соединения своих выходов SOCKS5 у самого сервера: пакет клиента к чужому адресу, который отдан программе (tproxy), и её ответ с
# этого чужого адреса. Посредник правил по доменам и DNS на сервере сюда не попадают: у них адрес сервера
SOX_UP, SOX_DOWN = "fib daddr type unicast", "fib saddr type unicast"


def acct_sox(wg_iface) -> str:
    """Учёт выходов SOCKS5 в той же таблице (этап 3.1, часть 3б): их соединения кончаются на самом сервере — в forward их нет.
    Ключ — адрес клиента и метка выхода из conntrack (её ставит c_socks). Только когда такой выход есть: остальным таблица — байт
    в байт прежняя. Наборы со счётчиками остаются, цепочки пишутся заново."""
    T, w = ACCT_TABLE, ifm(wg_iface)
    out = [f"table ip {T} {{}}"]
    for name in ("up_m", "down_m"):
        out.append(f"add set ip {T} {name} {{ type ipv4_addr . mark; size 65535; flags dynamic; }}")
    for hook in ("input", "output"):
        out += [f"add chain ip {T} c_acct_{hook} {{ type filter hook {hook} priority filter + 10; policy accept; }}",
                f"flush chain ip {T} c_acct_{hook}"]
    out.append(f'add rule ip {T} c_acct_input iifname {w} {SOX_UP} update @up_m {{ ip saddr . ct mark counter }} '
               f'comment "{acct_sox_marker(wg_iface)}"')
    out.append(f"add rule ip {T} c_acct_output oifname {w} {SOX_DOWN} update @down_m {{ ip daddr . ct mark counter }}")
    return "\n".join(out) + "\n"


def acct_has_sox(data: dict, wg_iface) -> bool:
    marker = acct_sox_marker(wg_iface)
    return any(isinstance(x, dict) and isinstance(x.get("rule"), dict) and x["rule"].get("comment") == marker
               for x in (data.get("nftables") or [] if isinstance(data, dict) else []))


def _acct_out(key) -> str | None:
    """Второй элемент ключа учёта → интерфейс «другой стороны»: имя — как есть, метка выхода SOCKS5 — имя его номера (awgrN; решение
    QUIC по имени держит в метке ещё и QUIC_CT_BIT). Другая метка — не выход: не считать."""
    if isinstance(key, str):
        return key
    n = (key & ~config.QUIC_CT_BIT) - config.MARK_BASE if isinstance(key, int) and not isinstance(key, bool) else 0
    return f"{config.IFACE_PREFIX}{n}" if 1 <= n <= config.MAX_UPSTREAMS else None


def parse_acct(data: dict, wg_iface) -> dict[tuple[str, str], list[int]] | None:
    """`nft -j list table ip awgr_acct` → {(ip, интерфейс): [от клиента, к клиенту]}; выход SOCKS5 — под именем awgrN.
    None — таблица не наша или устарела (нужно пересоздать)."""
    items = data.get("nftables") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return None
    marker = acct_marker(wg_iface)
    if not any(isinstance(x, dict) and isinstance(x.get("rule"), dict)
               and x["rule"].get("comment") == marker for x in items):
        return None
    out: dict[tuple[str, str], list[int]] = {}
    for x in items:
        s = x.get("set") if isinstance(x, dict) else None
        if not isinstance(s, dict) or s.get("table") != ACCT_TABLE or s.get("name") not in ("up", "down", "up_m", "down_m"):
            continue
        i = 0 if s["name"].startswith("up") else 1
        for e in s.get("elem") or []:
            e = e.get("elem") if isinstance(e, dict) else None
            if not isinstance(e, dict):
                continue
            key = (e.get("val") or {}).get("concat") if isinstance(e.get("val"), dict) else None
            cnt = e.get("counter") or {}
            b = cnt.get("bytes") if isinstance(cnt, dict) else None
            if not (isinstance(key, list) and len(key) == 2 and isinstance(key[0], str) and isinstance(b, int) and b >= 0):
                continue
            dev = _acct_out(key[1])
            if dev:
                out.setdefault((key[0], dev), [0, 0])[i] += b      # выход SOCKS5: обычные соединения и QUIC по имени — вместе
    return out


RACCT_TABLE = "awgr_racct"
RACCT_VER = 1


def racct_marker(wg_iface) -> str:
    return f"awgr-racct {RACCT_VER} {ifkey(wg_iface)}"


def racct_ruleset(wg_iface, slots, sox: bool = False) -> str:
    """Учёт трафика по правилам (1.24.0): счётчик на пару «адрес клиента + номер правила» по метке соединения
    (ct label), которую ставят цепочки политик (_policy_chain с labels). Отдельная таблица, как awgr_acct: основная
    пересоздаётся при каждой правке, а эта — никогда. Строки по номерам правил меняются (их столько, сколько
    номеров в политиках), поэтому цепочки очищаются и пишутся заново, а наборы со счётчиками остаются (add —
    без ошибки, если набор уже есть). Только считает: на путь пакетов не влияет.
    sox — есть выход SOCKS5: его соединения — в input и output (acct_sox)."""
    T, w = RACCT_TABLE, ifm(wg_iface)
    out = [f"table ip {T} {{}}"]
    for name in ("up", "down"):
        out.append(f"add set ip {T} {name} {{ type ipv4_addr . mark; size 65535; flags dynamic; }}")
    out.append(f"add chain ip {T} c_racct {{ type filter hook forward priority filter + 11; policy accept; }}")
    for c in ("c_racct", "r_up", "r_down"):
        out.append(f"add chain ip {T} {c}")
        out.append(f"flush chain ip {T} {c}")
    out.append(f'add rule ip {T} c_racct iifname {w} oifname != {w} jump r_up comment "{racct_marker(wg_iface)}"')
    out.append(f'add rule ip {T} c_racct oifname {w} iifname != {w} jump r_down')
    if sox:
        for hook, who in (("input", f"iifname {w} {SOX_UP} jump r_up"), ("output", f"oifname {w} {SOX_DOWN} jump r_down")):
            out += [f"add chain ip {T} c_racct_{hook} {{ type filter hook {hook} priority filter + 11; policy accept; }}",
                    f"flush chain ip {T} c_racct_{hook}", f"add rule ip {T} c_racct_{hook} {who}"]
    for k in sorted({int(x) for x in slots}):
        out.append(f"add rule ip {T} r_up ct label {k} update @up {{ ip saddr . {k:#x} counter }} return")
        out.append(f"add rule ip {T} r_down ct label {k} update @down {{ ip daddr . {k:#x} counter }} return")
    return "\n".join(out) + "\n"


def parse_racct(data: dict, wg_iface) -> dict[tuple[str, int], list[int]] | None:
    """`nft -j list table ip awgr_racct` → {(ip, номер правила): [от клиента, к клиенту]}. None — таблицы нет или
    она не наша (её нужно поставить заново: наборы, если есть, останутся со своими счётчиками)."""
    items = data.get("nftables") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return None
    marker = racct_marker(wg_iface)
    if not any(isinstance(x, dict) and isinstance(x.get("rule"), dict)
               and x["rule"].get("comment") == marker for x in items):
        return None
    out: dict[tuple[str, int], list[int]] = {}
    for x in items:
        st = x.get("set") if isinstance(x, dict) else None
        if not isinstance(st, dict) or st.get("table") != RACCT_TABLE or st.get("name") not in ("up", "down"):
            continue
        i = 0 if st["name"] == "up" else 1
        for e in st.get("elem") or []:
            if not isinstance(e, dict):
                continue
            el = e.get("elem") if isinstance(e.get("elem"), dict) else e
            key = (el.get("val") or {}).get("concat") if isinstance(el.get("val"), dict) else None
            cnt = el.get("counter") or {}
            b = cnt.get("bytes") if isinstance(cnt, dict) else None
            if not (isinstance(key, list) and len(key) == 2 and isinstance(key[0], str) and isinstance(b, int)
                    and b >= 0 and isinstance(key[1], int) and 0 <= key[1] <= config.RULE_DEFAULT_SLOT):
                continue
            out.setdefault((key[0], key[1]), [0, 0])[i] = b
    return out


class Sticky(int):
    """Выход N с запоминанием выхода у соединения (балансировка): первый пакет соединения
    записывает метку выхода в conntrack (ct mark), следующие берут её оттуда, пока этот выход
    среди рабочих выходов балансировки. Поэтому перенос клиента на другой выход не рвёт его открытые
    соединения: новые идут через новый выход, старые доживают на прежнем. Во всём остальном — то же
    число N (метка, таблица, учёт)."""
    __slots__ = ()

    def __repr__(self) -> str:
        return f"Sticky({int(self)})"


class Addr(str):
    """«Напрямую» с дополнительного исходящего адреса (1.25.0): строка "direct@<адрес>" (так её видят браузер, журнал и
    ключи политик sniproxy.py), k — номер адреса: метка addr_mark(k) → ip rule → своя таблица маршрутов. Не число: везде,
    где isinstance(…, int), — выход через туннель, а это не он."""

    def __new__(cls, ip: str, k: int):
        o = str.__new__(cls, "direct@" + ip)
        o.ip, o.k = ip, int(k)
        return o

    def __repr__(self) -> str:
        return f"Addr({self.ip!r}, {self.k})"


def addr_mark(k: int) -> int:
    return config.ADDR_MARK_BASE + int(k)


ADDR_LO, ADDR_HI = config.ADDR_MARK_BASE + 1, config.ADDR_MARK_BASE + config.ADDR_MAX


def out_chain(out) -> str:
    if isinstance(out, Addr):
        return f"o_a{out.k}"
    if out == "direct":
        return "o_direct"
    if out == "block":
        return "o_block"
    if isinstance(out, Sticky):
        return f"ob_u{int(out)}"
    return f"o_u{int(out)}"


def _mss(match: str, u: dict) -> str:
    """MSS clamp под MTU туннеля выхода: пересылка в обе стороны (c_forward) и свои соединения sniproxy.py (c_mss_out)."""
    mss = int(u.get("mtu", 1280)) - 40
    return f"\t\t{match} tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}"


def _okey(o):
    """Выход в ключе политики: Sticky(N) и N — разные цепочки; адрес — по номеру."""
    if isinstance(o, Addr):
        return ("addr", o.k)
    return ("sticky", int(o)) if isinstance(o, Sticky) else o


def _no_quic(block: bool) -> str:
    """Строка выхода без QUIC (SOCKS5 без галочки): UDP 443 — отказ, браузер сразу берёт TCP."""
    return f"\t\tudp dport 443 meta mark set {config.MARK_BLOCK:#x} accept\n" if block else ""


def _sticky_chain(name: str, num: int, alive: list[int], no_quic: bool = False, quic: bool = False, wait=()) -> str:
    marks = ", ".join(f"{mark_for(n):#x}" for n in alive)
    held = f"\t\tct mark {{ {', '.join(f'{mark_for(n):#x}' for n in sorted(wait))} }} goto o_block\n" if wait else ""
    m = mark_for(num)
    # QUIC «пропустить» (очередь, сайт не из правил): решение — этот выход, и оно остаётся в conntrack
    # с QUIC_CT_BIT, иначе после ответа сервера строка блока QUIC в политике оборвала бы соединение
    qpass = (f"\t\tudp dport 443 meta mark {config.QUIC_PASS_MARK:#x} meta mark set {m:#x} "
             f"ct mark set {m | config.QUIC_CT_BIT:#x} accept\n") if quic else ""
    # соединение, уже записанное на рабочий выход, доживает на нём; на выход, который ещё подключается, — ждёт его (блок на
    # доли секунды): через другой выход сайт увидел бы его с чужого адреса и оборвал; новое QUIC к выходу без QUIC — отказ
    return (f"\tchain {name} {{\n\t\tct mark {{ {marks} }} meta mark set ct mark accept\n{held}{_no_quic(no_quic)}"
            f"{qpass}\t\tmeta mark set {m:#x} ct mark set {m:#x} accept\n\t}}")


def _docker_who(wg_iface, docker: dict | None) -> list[tuple[str, str]] | None:
    """Кому закрыты сети Docker (Л1.08; с 1.27.0 — галочка у каждого протокола, С10): None — никому (у всех галочка
    «видят»); иначе пары условий «эти клиенты» — для c_forward (с интерфейсом) и для c_prerouting (интерфейс клиентов там
    уже проверен): у всех одно (один протокол или у всех одинаково) — интерфейс клиентов, текст правил как до 1.27.0;
    у закрытых протоколов — интерфейс их сервера ("iface", "awgw0" — режим хоста) или подсеть их клиентов ("net",
    "10.8.2.0/24" — маршрутизатор: все клиенты приходят по связи)."""
    if not (docker or {}).get("nets"):
        return None
    closed = docker.get("closed")
    if closed is None:
        return None if docker.get("open") else [(f"iifname {ifm(wg_iface)} ", "")]
    out = []
    for kind, v in closed:
        if kind == "iface":
            out.append((f'iifname "{v}" ', f'iifname "{v}" '))
        elif kind == "net":
            out.append((f"iifname {ifm(wg_iface)} ip saddr {v} ", f"ip saddr {v} "))
    return out or None


def _docker_lines(who: list[tuple[str, str]] | None, dns) -> list[str]:
    """Клиентам VPN закрыты сети Docker этого сервера (Л1.08): «закрытые» службы контейнеров (порт не опубликован —
    из интернета их не видно) были открыты любому клиенту по внутреннему адресу контейнера. Опубликованные порты
    (Docker подменил адрес назначения — ct status dnat) и DNS приложения AmneziaVPN (AmneziaDNS, порт 53: его
    вписывает клиентам приложение) — как раньше. Строки отказа — раньше любых решений c_forward. who — кому закрыты
    (_docker_who)."""
    if not who:
        return []
    # признак «Docker перенаправил» — бит: `ct status != dnat` nft сравнивает со всем полем (там и CONFIRMED, и
    # DST_NAT_DONE), условие истинно всегда — опубликованные порты на хосте были закрыты клиентам (Т3)
    rej = "ct status & dnat == 0 reject with icmp type admin-prohibited"
    dns = sorted(set(dns))
    ds = ", ".join(dns)
    out = []
    for m, _ in who:
        if not dns:
            out.append(f'\t\t{m}ip daddr @dock4 {rej}')
            continue
        out += [f'\t\t{m}ip daddr @dock4 ip daddr != {{ {ds} }} {rej}',
                f'\t\t{m}ip daddr {{ {ds} }} meta l4proto != {{ tcp, udp }} {rej}',
                f'\t\t{m}ip daddr {{ {ds} }} th dport != 53 {rej}']
    return out


def link_chains(wg_iface: str, link: dict) -> list[str]:
    """Режим контейнера (1.27.0): в маршрутизатор с интерфейса связи пропускаются только подсети клиентов (и ICMP
    самих входов — сообщения о размере пакета); всё прочее с неё — в никуда, раньше любых решений (raw), поэтому каждая
    строка «iifname <связь>» ниже значит «от клиента». «Напрямую» — подмена адреса клиента на адрес маршрутизатора на его
    выходе в интернет; позже (srcnat) подмены выходов и адресов (srcnat - 1): соединение берёт первую сделанную. Не в
    туннели выходов (awgr*) и не обратно в связь. Откуда пакет пришёл, эта строка узнаёт по адресу клиента, а не по интерфейсу: после
    выбора маршрута ядро до 5.7 (Ubuntu 20.04) его уже не помнит, и «Напрямую» там не работало вовсе — адрес клиента не менялся."""
    w = wg_iface
    subs = ", ".join(sorted(set(link.get("subnets") or ()))) or "0.0.0.0/32"
    return [f"""\tchain c_link {{
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tiifname "{w}" ip saddr {{ {subs} }} return
\t\tiifname "{w}" ip saddr {link["net"]} meta l4proto icmp return
\t\tiifname "{w}" drop
\t}}""", f"""\tchain c_link_nat {{
\t\ttype nat hook postrouting priority srcnat; policy accept;
\t\tip saddr {{ {subs} }} oifname != "{w}" oifname != "{config.IFACE_PREFIX}*" masquerade
\t}}"""]


def mark_for(num: int) -> int:
    return config.MARK_BASE + num


def _policy_key(policy: dict) -> tuple:
    key = (tuple((tuple(l), _okey(o)) for l, o in policy["rules"]), _okey(policy["default"]),
           tuple((tuple(l), str(o)) for l, o in policy.get("domain") or ()))
    if policy.get("dns"):          # без своего DNS ключ прежний: номера политик sniproxy.py не сдвигаются
        key += (tuple((tuple(l), str(o), tuple(d)) for l, o, d in policy["dns"]),)
    if policy.get("slots") is not None:
        # учёт по правилам (1.24.0): одинаковые правила в разном порядке — разные номера меток, значит разные политики
        key += (("slots", tuple(policy["slots"]), tuple(policy.get("dslots") or ())),)
    if policy.get("lims") is not None:
        # ограничения скорости правил (1.24.0): у одинаковых правил двух клиентов свои ограничения — свои политики
        key += (("lims", tuple(policy["lims"]), tuple(policy.get("dlims") or ())),)
    return key


def _set_block(name: str, cidrs: list[str], comment: str = "", key: str = "type ipv4_addr") -> str:
    lines = [f"\tset {name} {{", "\t\t" + key, "\t\tflags interval",
             "\t\tauto-merge"]
    if comment:
        lines.append(f'\t\tcomment "{comment}"')
    if cidrs:
        lines.append("\t\telements = {")
        for i in range(0, len(cidrs), 8):
            lines.append("\t\t\t" + ", ".join(cidrs[i:i + 8]) + ",")
        lines.append("\t\t}")
    lines.append("\t}")
    return "\n".join(lines)


# отметка правил «до панели» в их c_prerouting (generate(hold=True)): проход, увидевший её в ядре, ставит свой набор
HOLD_MARK = "awgr-hold-rules"
# «Фильтр по DNS» (1.21.0–1.26.0, убран в 1.27.0 — решение владельца 2026-12-05): его таблица в сети цели прежнего выпуска.
# Новая цель (обновление в режиме хоста, переезд входа) убирает её один раз (Engine._drop_old_dom, routernet.clean_input):
# её цепочка ставила пакетам клиентов к адресам набора бит 0x80000000, а правила панели его больше не снимают
OLD_DOM_TABLE = "awgr_dom"
# метки выходов (MARK_BASE + 1…MAX_UPSTREAMS) и политик sniproxy.py (SNIFF_OUT_BASE + i) — по старшим битам
EXIT_MASK = 0xFFFFFF00


def _policy_chain(name: str, policy: dict, available: set[str], sniff: bool = False,
                  outs=None, quic: bool = False, labels: bool = False, web_block: bool = False) -> str:
    """Цепочка политики. sniff — у политики есть правила по доменам: её TCP 80/443 идёт в
    sniproxy.py, а QUIC (UDP 443) блокируется — кроме пакетов, которые разобрала по имени очередь
    (quic: метка «пропустить» — дальше обычные правила; остальные решения цепочка c_prerouting
    принимает раньше), и браузер переходит на обычный HTTPS.
    outs — свои цепочки выходов (для q_* в hook output).
    labels — учёт по правилам: совпавшее правило ставит соединению метку conntrack со своим номером в политике
    (policy["slots"]), «По умолчанию» — RULE_DEFAULT_SLOT; по ним считает таблица racct_ruleset. У правила с
    ограничением скорости (policy["lims"]) — ещё метки RULE_LIM_BASE + номер ограничения и RULE_LIM_ANY.
    web_block — посредника нет, потому что панели нет, она его ещё не запустила или он не смог запуститься (generate:
    sni_wait): TCP 80/443 и QUIC — в блок, а не по правилам по адресам и «По умолчанию» (З2, Л1.09)."""
    oc = outs or out_chain
    slots = policy.get("slots") if labels else None
    lims = (policy.get("lims") or ()) if labels else ()
    lines = [f"\tchain {name} {{"]
    if web_block:
        # все, не только новые: сайт из правила ушёл бы по правилам по адресам, с «Напрямую» — с адреса сервера
        lines.append(f"\t\ttcp dport {{ 80, 443 }} goto {oc('block')}")
        lines.append(f"\t\tudp dport 443 goto {oc('block')}")
    if sniff:
        skip = f"meta mark != {config.QUIC_PASS_MARK:#x} " if quic else ""
        lines.append(f"\t\tudp dport 443 {skip}goto {oc('block')}")
        # только новые соединения: открытое раньше (до перенаправления) с этой меткой ушло бы по основной таблице мимо
        # выхода — перенаправить его уже нельзя, оно идёт по правилам ниже
        lines.append(f"\t\ttcp dport {{ 80, 443 }} ct state new meta mark set {config.SNIFF_MARK:#x} accept")
        # пакеты уже перенаправленных соединений (их ведёт conntrack) — посреднику, мимо правил по адресам
        lines.append("\t\ttcp dport { 80, 443 } ct status dnat accept")
    for i, (list_ids, out) in enumerate(policy["rules"]):
        lab = f"ct label set {int(slots[i])} " if slots is not None else ""
        if i < len(lims) and lims[i] is not None:
            lab += f"ct label set {config.RULE_LIM_BASE + int(lims[i])} ct label set {config.RULE_LIM_ANY} "
        for lid in list_ids:
            if lid in available:
                lines.append(f"\t\tip daddr @l_{lid} {lab}goto {oc(out)}")
    dlab = f"ct label set {config.RULE_DEFAULT_SLOT} " if slots is not None else ""
    lines.append(f"\t\t{dlab}goto {oc(policy['default'])}")
    lines.append("\t}")
    return "\n".join(lines)


def layout(global_policy: dict, client_policies: dict[str, dict], up_nums: set[int],
           balance: set[int] | frozenset = frozenset()) -> tuple[dict, dict]:
    """Уникальные политики и какому клиенту какая: ({имя: политика}, {IP клиента: имя}).
    Политика: {"rules": [(списки, выход)], "default": выход, "domain": [(списки доменов, выход)]}.
    Ту же раскладку использует sniproxy.py (через engine), поэтому имена должны совпадать.
    Ключ «@wg» среди client_policies — общая политика протокола (этап 3.1, часть 2: Engine._policies); та же, что у AmneziaWG, —
    её нет в ответе, и всё как до этапа 3.1. Хоть одна своя — в ответе и клиенты с политикой p_global: иначе клиент WireGuard с
    политикой как у AmneziaWG попал бы в общую своего протокола (split).
    balance — номера рабочих выходов балансировки: Sticky на другой выход становится обычным."""
    def norm(policy: dict) -> dict:
        # выход на несуществующий туннель → блок (безопасный вариант)
        # «Напрямую — адрес» приходит уже проверенным (Engine.resolve: адрес работает и его путь стоит)
        fix = lambda o: o if isinstance(o, Addr) or o in ("direct", "block") or o in up_nums else "block"  # noqa: E731
        # Sticky — только на рабочий выход балансировки (у «По умолчанию» и у правил с балансировкой, 1.24.0)
        unstick = lambda o: int(o) if isinstance(o, Sticky) and int(o) not in balance else o  # noqa: E731
        rules = [(l, unstick(fix(o))) for l, o in policy["rules"]]
        default = unstick(fix(policy["default"]))
        slots = policy.get("slots")
        # хвостовые правила ничего не меняют в пути — но с учётом по правилам (slots) их строки ставят свою метку
        while slots is None and rules and _okey(rules[-1][1]) == _okey(default):
            rules.pop()
        out = {"rules": rules, "default": default, "domain": list(policy.get("domain") or ())}
        if policy.get("dns"):                        # свой DNS правил по сайтам (только dnsproxy.py)
            out["dns"] = list(policy["dns"])
        if slots is not None:
            out["slots"] = list(slots)
            out["dslots"] = list(policy.get("dslots") or ())
        if policy.get("lims") is not None:
            out["lims"] = list(policy["lims"])
            out["dlims"] = list(policy.get("dlims") or ())
        return out

    gp = norm(global_policy)
    chains: dict[tuple, str] = {_policy_key(gp): "p_global"}
    client_map: dict[str, str] = {}
    policies: dict[str, dict] = {"p_global": gp}
    for ip, pol in sorted(client_policies.items()):
        p = norm(pol)
        key = _policy_key(p)
        if key not in chains:
            chains[key] = f"p_{len(chains)}"
            policies[chains[key]] = p
        client_map[ip] = chains[key]
    split = any(ip.startswith("@") and n != "p_global" for ip, n in client_map.items())
    return policies, {ip: n for ip, n in client_map.items() if n != "p_global" or split}


def proto_lines(client_map: dict[str, str], groups) -> list[tuple[str, str]]:
    """Общие политики протоколов, которые не как у AmneziaWG: [(условие «клиенты этого протокола», имя политики)] — после карты
    личных политик и до p_global. groups — system.client_groups: в маршрутизаторе протокол — подсеть, на хосте — интерфейс."""
    out = []
    for p, how, v in groups or ():
        n = client_map.get("@" + p)
        if n and n != "p_global":
            out.append((f"ip saddr {v} " if how == "net" else f'iifname "{v}" ', n))
    return out


def behind_lines(client_map: dict[str, str], groups, behind, by_iface: bool) -> list[tuple[str, str]]:
    """Сети за клиентами (app/behind.py) → [(условие, имя политики их клиента)]. by_iface — интерфейсов клиентов несколько (режим хоста): сеть —
    только со своего, такой же адрес у клиента другого протокола — его собственный."""
    iface = {p: f'iifname "{v}" ' for p, how, v in groups or () if how == "iface"} if by_iface else {}
    return [(f"{iface.get(p, '')}ip saddr {net} ", client_map.get(ip) or client_map.get("@" + p) or "p_global") for net, ip, p in behind or ()]


def private_behind(behind, own=()) -> list[str]:
    """Частные сети за клиентами, кроме адресов из своих подсетей серверов (own)."""
    inside = lambda n, nets: any(n.subnet_of(ipaddress.ip_network(x, strict=False)) for x in nets)  # noqa: E731
    return sorted({n for n, _, _ in behind or () if inside(x := ipaddress.ip_network(n), LOCAL_NETS) and not inside(x, own)})


def sniff_marks(policies: dict, slots: dict | None = None) -> dict[str, int]:
    """Метки соединений sniproxy.py для политик с правилами по доменам.
    slots — {политика: номер} движка между проходами (меняется здесь): у политики тот же номер, пока она есть.
    Иначе номера сдвигались бы при добавлении клиента, и на миг между новыми настройками sniproxy.py и прежними
    правилами nftables метка одной политики вела бы по правилам другой. Номер ушедшей политики занимается
    снова не раньше следующего прохода: до конца этого он ещё в прежних правилах nftables."""
    names = sorted((n for n, p in policies.items() if p.get("domain")), key=lambda n: (n != "p_global", n))
    if slots is None:
        return {n: config.SNIFF_OUT_BASE + i for i, n in enumerate(names)}
    keys = {n: _policy_key(policies[n]) for n in names}
    busy = set(slots.values())
    new = {k: slots[k] for k in keys.values() if k in slots}
    free = (i for i in itertools.count() if i not in busy)
    for n in names:
        if keys[n] not in new:
            new[keys[n]] = next(free)
    slots.clear()
    slots.update(new)
    return {n: config.SNIFF_OUT_BASE + new[keys[n]] for n in names}


def _addr_guard(addrs: dict[int, dict], verdict: str, post: bool = False) -> list[str]:
    """Защита «Напрямую — адрес» (1.25.0): пакет с меткой адреса K уходит только через интерфейс своего пути (post — и
    после подмены — только с этим адресом на хосте); метка номера без пути — никуда. Только точные метки панели."""
    out = []
    for k, a in sorted(addrs.items()):
        m = addr_mark(k)
        lo = 'oifname != "lo" ' if post else ""     # соединение посредника к адресу самого сервера — через lo
        out.append(f'\t\tmeta mark {m:#x} {lo}oifname != "{a["dev"]}" {verdict}')
        if post and a.get("nat") == "snat":
            out.append(f"\t\tmeta mark {m:#x} {lo}ip saddr != {a['ip']} {verdict}")
    known = ", ".join(f"{addr_mark(k):#x}" for k in sorted(addrs))
    out.append(f"\t\tmeta mark {ADDR_LO:#x}-{ADDR_HI:#x} " + (f"meta mark != {{ {known} }} " if known else "") + verdict)
    return out


def _own_lim() -> str:
    """Условие «метка панели с битами номера ограничения»: биты RULE_LIM_MASK есть, а остальная метка — выход, политика
    sniproxy.py или RULE_LIM_TAG (RULE_LIM_OWN). Чужие метки с теми же битами (Tailscale: 0x40000, 0x80000) — мимо."""
    return (f"meta mark & {config.RULE_LIM_MASK:#x} != 0x0 "
            f"meta mark & {0xFFFFFFFF ^ config.RULE_LIM_MASK:#x} {{ {config.RULE_LIM_OWN} }}")


def _lim_label(j: int) -> str:
    """Строка rl_lab/q_lab: номер ограничения j в битах RULE_LIM_MASK метки → метки соединения."""
    return (f"\t\tmeta mark & {config.RULE_LIM_MASK:#x} == {(j + 1) << config.RULE_LIM_SHIFT:#x} "
            f"ct label set {config.RULE_LIM_BASE + j} ct label set {config.RULE_LIM_ANY}\n")


SHARE_SEEN = 5          # с: клиент, от которого что-то приходило так недавно, — «качает» (деление предела с программой)


def _limit_object(name: str, bps: float) -> str:
    """Предел правила (rl_<номер>_<сторона>: d — к клиентам, u — от них) или доля ядра в нём (rs_…). Без burst: у «limit» в байтах ядро и так держит запас в секунду на
    этой скорости (rate + burst) — с ним TCP через VPN с задержкой 100–200 мс добирает до предела; первая секунда после паузы может
    быть быстрее."""
    return f"limit {name} {{\n\t\trate over {max(1, int(bps))} bytes/second\n\t}}"


def with_rates(text: str, rates: dict[tuple[int, str], float]) -> str:
    """Набор правил с нынешними долями ядра в пределах, которые оно делит с программой выходов SOCKS5 (engine/share.py). Доли меняются на
    ходу, поэтому в самом наборе доля — целый предел: сравнивается с ним."""
    for (j, d), bps in rates.items():
        text = re.sub(rf"limit rs_{j}_{d} {{[^}}]*}}", _limit_object(f"rs_{j}_{d}", bps), text)
    return text


def limit_swap(text: str, rates: dict[tuple[int, str], float]) -> str:
    """Команды nft: сменить доли ядра на ходу, не трогая остального набора (text — то, что стоит). Обновлять «limit» ядро не
    умеет, а удалить не даёт, пока на него ссылается правило: одной транзакцией — цепочки пределов пусты, предел новый, те же строки."""
    out, back, T = [], [], config.NFT_TABLE  # noqa: N806
    for name in ("rl_f", "rl_i"):
        m = re.search(rf"\tchain {name} {{\n(.*?)\n\t}}", text, re.S)
        if not m:
            return ""
        out.append(f"flush chain ip {T} {name}")
        back += [f"add rule ip {T} {name} {ln.strip()}" for ln in m[1].split("\n") if ln.strip()]
    for (j, d), bps in sorted(rates.items()):
        out += [f"delete limit ip {T} rs_{j}_{d}", "add " + _limit_object(f"rs_{j}_{d}", bps).replace("limit ", f"limit ip {T} ", 1)]
    return "\n".join([*out, *back]) + "\n"


def _limit_chains(wg, limits: dict[int, tuple[int, int]], labels: bool, sox: bool = False, shared=()) -> list[str]:
    """Ограничение скорости правил (1.24.0). Предел — общий «limit» на правило и сторону; пакеты сверх него
    отбрасываются там, куда приходят: от клиента (транзитные — forward, к sniproxy.py — input) и из сети (транзитные к
    клиенту — forward, ответы сайтов посреднику — input). Потеря при приёме для отправителя — обычная потеря в сети:
    TCP сбавляет скорость. Отбрасывать отправляемое самим сервером (ответы посредника клиенту) нельзя: потерянное в
    своём же стеке TCP не считает потерей и ждёт таймера.
    c_rlim_out (labels, даже без ограничений: на неё полагается номер в метках сокетов посредника, см. _rlim_key) —
    номер ограничения из метки сокета sniproxy.py → метки соединения, биты снимаются (и служебная RULE_LIM_TAG у сокетов
    без своей метки); type route: с исходной меткой маршрут выбирается заново, до c_output. Только метки панели
    (_own_lim): на сервере «на хосте» цепочка видит пакеты всех программ, а Tailscale держит в тех же битах свои метки.
    sox — есть выход SOCKS5: предел правила на его дороге держит сама программа (порт пары «выход, номер»), и здесь её соединения
    — мимо: и с клиентом (к посреднику — только перенаправленные, dnat), и с самим сервером (через lo).
    shared — номера, чей предел делят ядро и программа (engine/share.py): у них перед пределом — доля ядра (rs_: её меняют на ходу, а у
    нового «limit» в запасе целая секунда — сам предел стоит на месте и лишнего не пропустит), счётчики прошедшего (rp_) и
    выброшенного (rd_) по сторонам и список клиентов, от которых что-то приходило за последние секунды (rc_; «update», а не «add»: «add» срок
    не продлевает, и клиент, который не умолкал, пропадал из списка раз в SHARE_SEEN — доли прыгали, Э1.03)."""
    out = []
    if labels:
        strip = 0xFFFFFFFF ^ config.RULE_LIM_MASK
        out.append("\tchain rl_lab {\n" + "".join(_lim_label(j) for j in sorted(limits))
                   + f"\t\tmeta mark set meta mark & {strip:#x}\n"
                   + f"\t\tmeta mark {config.RULE_LIM_TAG:#x} meta mark set 0x0\n\t}}")
        out.append("\tchain c_rlim_out {\n\t\ttype route hook output priority mangle - 1; policy accept;\n"
                   f"\t\t{_own_lim()} jump rl_lab\n\t}}")
    if not limits:
        return out
    fw, inp = [], []
    inner = ifm([*ifaces(wg), "lo"] if sox else wg)
    wg = ifm(wg)
    mine = "ct status dnat " if sox else ""
    for j, (down, up) in sorted(limits.items()):
        lab = f"ct label {config.RULE_LIM_BASE + j}"
        if j in shared:
            fw.append(f"\t\tiifname {wg} {lab} update @rc_{j} {{ ip saddr }}")
            inp.append(f"\t\tiifname {wg} {mine}{lab} update @rc_{j} {{ ip saddr }}")
        for d, on, who, whi in (("u", up, f"iifname {wg} ", f"iifname {wg} {mine}"), ("d", down, f"oifname {wg} ", f"iifname != {inner} ")):
            if not on:
                continue
            for rows, cond in ((fw, who), (inp, whi)):
                if j not in shared:
                    rows.append(f'\t\t{cond}{lab} limit name "rl_{j}_{d}" drop')
                    continue
                rows += [f'\t\t{cond}{lab} limit name "{kind}_{j}_{d}" counter name "rd_{j}_{d}" drop' for kind in ("rs", "rl")]
                rows.append(f'\t\t{cond}{lab} counter name "rp_{j}_{d}"')
    out.append("\tchain rl_f {\n" + "\n".join(fw) + "\n\t}")
    out.append("\tchain rl_i {\n" + "\n".join(inp) + "\n\t}")
    # до c_forward и до учёта (racct — filter + 11): отброшенное не считается
    out.append("\tchain c_rlim_fwd {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n"
               f"\t\tct label {config.RULE_LIM_ANY} jump rl_f\n\t}}")
    out.append("\tchain c_rlim_in {\n\t\ttype filter hook input priority filter - 1; policy accept;\n"
               f"\t\tct label {config.RULE_LIM_ANY} jump rl_i\n\t}}")
    return out


def _c2c_lines(names: list[str], c2c) -> list[str]:
    """Клиент к клиенту (без маршрутизатора: хост, демо). c2c — bool у всех или {интерфейс: bool}. Между разными
    интерфейсами клиентов (AmneziaWG и WireGuard на хосте) — отказ всегда."""
    out = []
    for a in names:
        for b in names:
            see = (c2c.get(a, True) if isinstance(c2c, dict) else bool(c2c)) if a == b else False
            if not see:
                out.append(f'\t\tiifname "{a}" oifname "{b}" reject with icmp type admin-prohibited')
    return out

def _dns_rules(names: list[str], w: str, dns_to) -> tuple[list[tuple[str, str]], list[str]]:
    """Перехват DNS клиентов (generate, dns_to) → ([(условие «эти клиенты», адрес)], интерфейсы, которым закрыт 853).
    Строка или словарь, где все интерфейсы клиентов — к одному адресу, — одной строкой, как до 1.27.0. Интерфейс без
    адреса (None) или которого нет в словаре — к первому известному: мимо перехвата запрос не уйдёт."""
    if not dns_to:
        return [], []
    if isinstance(dns_to, str):
        return [(f"iifname {w} ", dns_to)], list(names)
    known = [a for a in dns_to.values() if a]
    if not known:
        return [], []
    dns_of = {n: dns_to.get(n) or known[0] for n in names}
    if len(set(dns_of.values())) == 1:
        return [(f"iifname {w} ", known[0])], list(names)
    return [(f'iifname "{n}" ', a) for n, a in dns_of.items()], list(names)


DNS_ON = "dns_on"       # адреса сервера, где на 53 слушает программа DNS панели (режим хоста)


def dns_open(addrs) -> str:
    """Команды nft: порт 53 открыт клиентам на этих адресах сервера, на остальных — закрыт (generate, c_dns_in)."""
    t = config.NFT_TABLE
    return f"flush chain ip {t} {DNS_ON}\n" + "".join(f"add rule ip {t} {DNS_ON} ip daddr {a} accept\n" for a in addrs)


LEAF = 8                # строк в одной цепочке выбора (_pick)


def _pick(name: str, field: str, pairs: list[tuple[int, str, str]]) -> tuple[str, list[str]]:
    """Выбор цепочки по значению без карты вердиктов (generate, host_nft): (строки на место, цепочки). pairs — (число для порядка, как
    писать, куда). Немного — просто строками; много — деревом сравнений: на сотне клиентов 4 шага и до восьми строк, а не сто."""
    pairs = sorted(pairs)
    if len(pairs) <= LEAF:
        return "".join(f"\t\t{field} {v} goto {to}\n" for _, v, to in pairs), []
    out, todo, n = [], [(0, pairs)], 1
    while todo:
        i, part = todo.pop()
        if len(part) <= LEAF:
            body = "".join(f"\t\t{field} {v} goto {to}\n" for _, v, to in part)
        else:
            mid = len(part) // 2
            body = f"\t\t{field} < {part[mid][1]} goto {name}{n}\n\t\tgoto {name}{n + 1}\n"
            todo += [(n, part[:mid]), (n + 1, part[mid:])]
            n += 2
        out.append(f"\tchain {name}{i} {{\n{body}\t}}")
    return f"\t\tjump {name}0\n", out


def sox_chains(wg_iface, ups: list[dict], reject: bool = True) -> list[str]:
    """Дорога выходов SOCKS5 (этап 3.1, часть 3б; DEVELOPMENT.md, «SOCKS5 exits of our own»). ups — выходы с "sox": {"port": порт
    программы | None, "lims": {номер ограничения: порт}}. Пакет с меткой такого выхода маршрут ведёт на этот же сервер (таблица
    выхода — `local default dev lo`): наружу мимо выхода ему уйти некуда. Здесь он отдаётся сокету программы, нет программы или
    порта — отказ сразу.

    c_socks — после всех подмен адреса (DNS на сервере, посредник, порты Docker: dstnat … dstnat + 10). По строкам:
      * перенаправленное ими и адреса самого сервера — мимо, как у остальных выходов;
      * «пакет велик» и другие ошибки ICMP о соединениях программы (их шлёт вход: у его туннеля MTU меньше, чем у связи) — ей же:
        иначе большие пакеты к такому клиенту пропадали бы молча, соединение висело;
      * «Блокировать» — отказ уже здесь: пакет живого соединения ядро отдаёт сокету программы раньше, чем дойдёт до c_forward;
      * метка выхода — в conntrack: по ней ответ программы считается в трафик этого выхода (acct_sox).
    c_socks_out — с выхода к клиентам только ответы (как строка `iifname "awgr*"` в c_forward, Ч3б.10): повтор последних данных
    программой после смены пути завёл бы запись «сайт → клиент», и пакеты клиента пошли бы по ней со своим внутренним адресом.
    reject — ядро умеет отказ в prerouting (5.9+); нет — пакет пропадает молча."""
    w = ifm(wg_iface)
    marks = sorted(mark_for(u["num"]) for u in ups)
    every = ", ".join(f"{m:#x}" for m in marks)
    known = ", ".join(f"{m:#x}" for m in [*marks, *(m | config.QUIC_CT_BIT for m in marks)])
    no = "reject with icmp type admin-prohibited" if reject else "drop"
    out = ["\tchain c_socks {", "\t\ttype filter hook prerouting priority dstnat + 20; policy accept;",
           "\t\tct status dnat return", "\t\tfib daddr type local return",
           f"\t\tiifname {w} meta l4proto icmp ct state related ct mark {{ {known} }} meta mark set {marks[0]:#x} accept",
           f"\t\tiifname {w} meta mark {config.MARK_BLOCK:#x} {no}", f"\t\tmeta mark != {{ {every} }} return",
           f"\t\tct mark & {config.QUIC_CT_BIT:#x} == 0x0 ct mark set meta mark"]
    for u in sorted(ups, key=lambda x: x["num"]):
        m, s = mark_for(u["num"]), u["sox"]
        rows = [(f"ct label {config.RULE_LIM_BASE + int(j)} ", p) for j, p in sorted((s.get("lims") or {}).items())] + [("", s.get("port"))]
        out += [f"\t\tmeta mark {m:#x} {lab}meta l4proto {{ tcp, udp }} tproxy to 127.0.0.1:{int(p)} accept" for lab, p in rows if p]
    if reject:
        out.append("\t\tmeta l4proto tcp reject with tcp reset")
    out += [f"\t\t{no}", "\t}", "\tchain c_socks_out {", "\t\ttype filter hook output priority filter; policy accept;",
            f"\t\toifname {w} ct state new fib saddr type != local drop", "\t}"]
    return ["\n".join(out)]


def generate(wg_iface, lists: dict[str, list[str]], upstreams: list[dict],
             global_policy: dict, client_policies: dict[str, dict], sniff_port: int | None = None,
             balance: set[int] | frozenset = frozenset(),
             quic: bool = False, strict: bool = False, slots: dict | None = None, labels: bool = False,
             limits: dict[int, tuple[int, int]] | None = None, addrs: dict[int, dict] | None = None,
             dns_to: str | dict | None = None, sni_wait: bool = False, docker: dict | None = None,
             link: dict | None = None, c2c=True, closed_ifaces=(), own_nets=(), hold: bool = False, groups=(), late=(),
             bal_wait=(), sox_reject: bool = True, host_nft: bool = False, shared=(), behind=()) -> str:
    """wg_iface — интерфейс, с которого приходят клиенты: интерфейс сервера (хост, демо) или интерфейс связи
    маршрутизатора (режим контейнера с 1.27.0; link — {"subnets": [подсети клиентов], "net": подсеть связи}): тогда с
    него пропускаются только подсети клиентов (c_link: всё, что прошло, — трафик клиентов), и клиентам, которые идут
    «Напрямую», маршрутизатор сам подменяет адрес отправителя на выходе в интернет (c_link_nat; раньше это делал start.sh
    контейнера AmneziaWG). Список — режим хоста с сервером WireGuard (1.27.0, этап 2.2, часть 3): ["awg0", "awgw0"] — каждая
    строка «от клиентов» смотрит оба (iifname { … }); клиенты разных протоколов друг друга не видят никогда (решение
    владельца 2026-12-05, 2А), а свои — по c2c своего интерфейса.
    c2c — «Клиенты видят друг друга» (проверка Ф, Ф1-04): bool — у всех интерфейсов одно (так до этапа 2.2), {интерфейс:
    bool} — у каждого своё (режим хоста: settings.client_to_client у AmneziaWG, settings.wg.client_to_client у WireGuard).
    В режиме контейнера (link) это решает страж входа.
    closed_ifaces — интерфейсы, с которых ничего не пересылается (режим хоста: сервер WireGuard или AmneziaWG выключен, С7 —
    запустили его руками до следующего прохода, — его клиенты никуда, а не мимо правил; его службу проход остановит снова).
    own_nets — подсети клиентов всех серверов цели (из конфигов на диске): пакет клиента к ним уходит только в интерфейс
    клиентов. Сервер AmneziaWG на хосте перезапускается или упал (awg0 нет) — запросы DNS клиентов WireGuard к DNS на
    сервере (10.8.1.1) и их соединения, перенаправленные в посредника, иначе шли по маршруту по умолчанию наружу: имена
    сайтов открытым текстом в сеть хостинга (проверка Ц, Ц2-02).
    sniff_port — где слушает sniproxy.py (правила по доменам);
    None — посредника нет, правила по доменам не действуют, работают только правила по адресам.
    sni_wait — посредника нет, потому что нет панели (правила до туннелей, «до панели», при остановке), у сервера нет
    адреса в туннеле или посредник не смог запуститься (Л1.09): у клиентов с
    правилами по доменам TCP 80/443 и QUIC — в блок (сайты в это время не открываются, но и мимо выхода не идут, З2);
    остальной их трафик — по правилам по адресам и «По умолчанию». strict важнее (весь их трафик — в блок).
    balance — номера рабочих выходов балансировки: соединение, записанное в conntrack на один из них,
    остаётся на нём (цепочки ob_u*, выход Sticky в политике). bal_wait — номера её выходов, которые ещё подключаются
    (запуск панели, перезапуск туннеля): записанные на них соединения ждут их, а не уходят через другой выход.
    docker — {"nets": [сети Docker сервера], "dns": [адреса AmneziaDNS], "open": галочка «Клиенты видят контейнеры
        Docker»}: клиентам закрыт путь к контейнерам Docker (Л1.08), кроме опубликованных портов (ct status dnat) и DNS
        приложения AmneziaVPN (порт 53); с open — открыт. И так и так соединение, которое Docker перенаправил в свой
        контейнер (опубликованный порт), идёт к нему, а не в выход клиента (c_docker, У6). None — сетей нет.
    quic — первые пакеты QUIC таких клиентов идут в очередь ядра (sniproxy.py разбирает имя), а не
    блокируются: цепочка c_quic; без слушателя (bypass) пакет блокируется, как без очереди.
    strict — правила по доменам сейчас не действуют (sniff_port None), а выбрано «тогда блокировать»:
    у клиентов с правилами по доменам весь трафик (кроме местных сетей и самого сервера) — в блок.
    labels — учёт трафика по правилам (1.24.0): правила политик ставят метку conntrack (ct label) со своим номером.
    limits — ограничения скорости правил (1.24.0, только с labels): {номер j: (к клиентам, от клиентов) байт/с; 0 — нет}.
    shared — номера ограничений, чей предел делят ядро и программа выходов SOCKS5 (engine/share.py): со счётчиками.
    addrs — исходящие адреса, чей путь стоит (1.25.0): {номер K: {"ip", "dev", "nat"}}; dev — интерфейс, через который
    уходит «Напрямую — адрес» (на хосте — интерфейс маршрута по умолчанию, в контейнере — сеть Docker адреса), nat:
    "snat" (на хосте: подменить адрес отправителя на этот) | "masq" (в контейнере: адрес этой сети, дальше — Docker).
    Адрес без пути — блок (o_a<K> ставит метку блока): метка адреса без своего ip rule ушла бы по основной таблице —
    «Напрямую» с адреса системы.
    groups — [(протокол, "net" | "iface", подсеть или интерфейс)] (этап 3.1, часть 2): у протокола со своей общей политикой
    («@wg» в client_policies) клиент, которого нет в карте, — по ней: панель узнаёт о новом клиенте на миг позже, чем он
    подключается, и по политике AmneziaWG он шёл бы мимо выхода своего протокола.
    dns_to — адрес DNS на сервере (включён «DNS на сервере», 1.25.0, П5): все обычные запросы DNS клиентов (UDP и TCP
    53, к любому адресу) идут к нему — и второй DNS из конфига, и DNS, вписанный на устройстве: иначе имена сайтов правил
    «через выход» уходили бы мимо выхода открытым текстом. DoT и DoQ клиентов (порт 853) — отказ (Л2.06). Свои запросы
    сервера (dnsproxy.py — output) не задеты. Словарь {интерфейс: адрес | None} — режим хоста (этап 2.3, часть 1в): одна
    программа DNS слушает адреса всех серверов (один DNS на все протоколы — этап 2.4, часть 2б), запросы клиентов с
    интерфейса — к адресу его сервера; адреса пока нет (None) — к первому известному. Одинаковые адреса у всех — прежний
    текст.
    behind — [(сеть, адрес клиента, протокол)] (app/behind.py): сети за клиентами — роутер со своей сетью, второй адрес — туда же, куда их
    клиент. Строками после личных политик, узкие первыми; таких клиентов нет — текст прежний.
    upstreams — {"num", "snat", "mtu", "no_quic"}; выход SOCKS5 — ещё "sox" (sox_chains; sox_reject — её reject).
    host_nft — режим хоста: таблицу панели читает и nft самой системы, а прежние его выпуски (Debian 11 и 12: 0.9.8, 1.0.6) падают —
    целиком, на любой команде, — на карте вердиктов и на наборах `type ipv4_addr`, записанных новым nft из образа. Служба сервера
    WireGuard тогда не запускалась («нет правил панели»), не работал и файрвол владельца сервера. Поэтому выбор политики — сравнениями
    (_pick), наборы — `typeof`; файл «до панели» (hold) загружает сам nft системы, и там наборы прежние: 0.9.3 (Ubuntu 20.04) `typeof`
    не знает.
    late — [(номер выхода, адрес его туннеля)]: куда отдавать сбросы ядра (c_late) — все выходы AmneziaWG и WireGuard из настроек, а не
    только запущенные: туннель встаёт раньше набора, который о нём знает.
    hold — правила «до панели» (файл сервера, без туннелей: выходы в блок): первая строка c_prerouting с отметкой HOLD_MARK.
    По ней проход панели узнаёт, что вместо её набора стоят они (служба сервера загрузила свой файл, пока таблицы панели не
    было), — и ставит свой, даже когда его текст не менялся."""
    T = config.NFT_TABLE
    names = ifaces(wg_iface)
    w = ifm(wg_iface)
    # DNS на сервере (этап 2.3, часть 1в): [(«эти клиенты», адрес)]; у всех один — одной строкой
    dns_rules, dns_ifs = _dns_rules(names, w, dns_to)
    up_nums = {u["num"] for u in upstreams}
    sox = [u for u in upstreams if u.get("sox")]
    tuns = [u for u in sorted(upstreams, key=lambda x: x["num"]) if not u.get("sox")]      # у выхода SOCKS5 туннеля нет
    alive = sorted(n for n in balance if n in up_nums)
    policies, client_map = layout(global_policy, client_policies, up_nums, balance)
    by_proto = proto_lines(client_map, groups)
    lan = behind_lines(client_map, groups, behind, len(names) > 1)
    client_map = {ip: n for ip, n in client_map.items() if not ip.startswith("@")}
    addrs = {int(k): v for k, v in (addrs or {}).items() if 1 <= int(k) <= config.ADDR_MAX}
    addr_ks = sorted({o.k for p in policies.values() for o in [p["default"], *(o for _, o in p["rules"])]
                      if isinstance(o, Addr)} | set(addrs))
    marks = sniff_marks(policies, slots) if sniff_port else {}

    used_lists = sorted({lid for p in policies.values() for l, _ in p["rules"] for lid in l})
    available = {lid for lid in used_lists if lists.get(lid)}

    quic = bool(quic and marks)
    key = "typeof ip saddr" if host_nft and not hold else "type ipv4_addr"
    out = [f"table ip {T}", f"delete table ip {T}", f"table ip {T} {{"]
    out.append(_set_block("local4", LOCAL_NETS, key=key))
    nets = sorted(set((docker or {}).get("nets") or ()))
    dock_who = _docker_who(wg_iface, docker)              # кому закрыты (без галочки «видят контейнеры»)
    if nets:
        out.append(_set_block("dock4", nets, key=key))
    for lid in sorted(available):
        out.append(_set_block(f"l_{lid}", lists[lid], key=key))
    limits = {int(j): v for j, v in (limits or {}).items() if 0 <= int(j) < config.RULE_LIM_MAX} if labels else {}
    for j, pair in sorted(limits.items()):
        for d, bps in zip("du", pair):
            if bps:
                out.append("\t" + _limit_object(f"rl_{j}_{d}", bps))
                if j in shared:
                    out += ["\t" + _limit_object(f"rs_{j}_{d}", bps), f"\tcounter rp_{j}_{d} {{\n\t}}", f"\tcounter rd_{j}_{d} {{\n\t}}"]
        if j in shared and any(pair):
            out.append(f"\tset rc_{j} {{\n\t\t{key}\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout {SHARE_SEEN}s\n\t}}")

    if not host_nft:
        to_policy = "\t\tip saddr vmap @clients\n"
        out.append("\tmap clients {")
        out.append("\t\ttype ipv4_addr : verdict")
        if client_map:
            out.append("\t\telements = {")
            for ip, ch in client_map.items():
                out.append(f"\t\t\t{ip} : goto {ch},")
            out.append("\t\t}")
        out.append("\t}")
    else:
        to_policy, tree = _pick("cl_", "ip saddr", [(int(ipaddress.ip_address(ip)), ip, ch) for ip, ch in client_map.items()])
        out += tree

    # QUIC, разобранный по имени (метка из очереди или из conntrack), — сразу на выбранный путь, и
    # решение запоминается в conntrack для остальных пакетов соединения. «Пропустить» тоже
    # запоминается (и идёт дальше, к обычным правилам политики): иначе пакеты после ответа сервера —
    # уже не «новые», в очередь не идут и без метки попали бы в строку блока QUIC политики
    # закрытое клиентам (служебные адреса облака, сети Docker сервера) — без политики: такие пакеты идут прямо в
    # c_forward к своему отказу. Политика с правилами по доменам перенаправила бы TCP 80/443 в посредника на самом
    # сервере, а его соединение c_forward не видит — посредник доставал служебный адрес Azure от имени сервера (Т1)
    # закрытое клиентам протокола — тех, у кого сети Docker закрыты (у всех — строкой как до 1.27.0)
    dock_ret = "".join(f"\t\t{pre}ip daddr @dock4 return\n" for _, pre in dock_who or ())
    closed = f"\t\tip daddr {{ {', '.join(CLOUD_ADDRS)} }} return\n" + dock_ret
    bits = config.QUIC_SLOT_MASK | config.RULE_LIM_MASK
    qlab = (f"\t\tudp dport 443 meta mark & {bits:#x} != 0x0 jump q_lab\n") if quic else ""
    quic_line = qlab + (f"\t\tudp dport 443 meta mark {config.QUIC_PASS_MARK:#x} "
                 f"ct mark set {config.QUIC_PASS_MARK | config.QUIC_CT_BIT:#x}\n"
                 f"\t\tudp dport 443 meta mark != 0x0 "
                 f"meta mark != {config.QUIC_PASS_MARK:#x} "
                 f"ct mark set meta mark | {config.QUIC_CT_BIT:#x} accept\n") if quic else ""
    proto_goto = "".join(f"\t\t{who}goto {n}\n" for who, n in [*lan, *by_proto])
    out.append(f"""\tchain c_prerouting {{
\t\ttype filter hook prerouting priority mangle + 10; policy accept;
\t\tiifname != {w} return{f' comment "{HOLD_MARK}"' if hold else ""}
\t\tip daddr @local4 return
{closed}{quic_line}{to_policy}{proto_goto}\t\tgoto p_global
\t}}""")

    if nets:
        # Опубликованный порт службы в Docker этого сервера (на хосте: DNAT Docker к адресу сервера). Метку выхода политика
        # ставит раньше (mangle + 10), чем Docker подменяет адрес (dstnat), и выбор маршрута по метке уводил соединение в
        # туннель выхода с адресом контейнера — служба не открывалась у клиентов через выход и «Напрямую — адрес» (так
        # было и в 1.25.0; проверка У, У6). Перенаправленное Docker в свой контейнер остаётся на этом сервере: метку
        # снять до маршрута; «Блокировать» остаётся блоком
        out.append(f"""\tchain c_docker {{
\t\ttype filter hook prerouting priority dstnat + 10; policy accept;
\t\tiifname {w} ct status dnat ip daddr @dock4 meta mark & 0xffff != {config.MARK_BLOCK:#x} meta mark set 0x0
\t}}""")

    for name in sorted(policies, key=lambda n: (n != "p_global", n)):
        if strict and not sniff_port and policies[name].get("domain"):
            out.append(f"\tchain {name} {{\n\t\tgoto o_block\n\t}}")
            continue
        out.append(_policy_chain(name, policies[name], available, name in marks, quic=quic,
                                 labels=labels,
                                 web_block=sni_wait and not sniff_port and bool(policies[name].get("domain"))))
    if quic:
        # вердикт QUIC с номером правила (биты QUIC_SLOT_MASK; их ставит sniproxy.py, только когда этот набор уже
        # стоит) — метка соединения для учёта; биты снимаются всегда: с ними метка выхода не совпала бы с ip rule
        # (и номер ограничения скорости правила — биты RULE_LIM_MASK: метки RULE_LIM_BASE + j и RULE_LIM_ANY)
        strip = 0xFFFFFFFF ^ bits
        qs = sorted({int(k) for n in marks for k in (policies[n].get("dslots") or ())}) if labels else []
        lab = "".join(_lim_label(j) for j in sorted(limits))
        lab += "".join(f"\t\tmeta mark & {config.QUIC_SLOT_MASK:#x} == {(k + 1) << config.QUIC_SLOT_SHIFT:#x} "
                       f"ct label set {k} meta mark set meta mark & {strip:#x} return\n" for k in qs)
        out.append(f"\tchain q_lab {{\n{lab}\t\tmeta mark set meta mark & {strip:#x}\n\t}}")

    out.append("\tchain o_direct {\n\t\taccept\n\t}")
    out.append(f"\tchain o_block {{\n\t\tmeta mark set {config.MARK_BLOCK:#x} accept\n\t}}")
    for k in addr_ks:
        m = addr_mark(k) if k in addrs else config.MARK_BLOCK
        out.append(f"\tchain o_a{k} {{\n\t\tmeta mark set {m:#x} accept\n\t}}")
    no_quic = {u["num"] for u in upstreams if u.get("no_quic")}
    for u in sorted(upstreams, key=lambda x: x["num"]):
        out.append(f"\tchain o_u{u['num']} {{\n{_no_quic(u['num'] in no_quic)}"
                   f"\t\tmeta mark set {mark_for(u['num']):#x} accept\n\t}}")
    for n in alive:
        out.append(_sticky_chain(f"ob_u{n}", n, alive, n in no_quic, quic, set(bal_wait) - set(alive)))

    fwd = [
        "\tchain c_forward {",
        "\t\ttype filter hook forward priority filter; policy accept;",
        # с выхода — только к клиентам, раньше всего (Я1а.01, Я1а.02): сменился путь, запись соединения убрали, а сайт ещё шлёт — без
        # записи нет и обратной подмены адреса, и его пакеты (с содержимым) ядро пересылало по основной таблице в сеть хостинга; так же
        # выходной сервер слал в интернет с нашего адреса. На хосте это прикрывала только чужая политика FORWARD DROP от Docker
        f'\t\tiifname "{config.IFACE_PREFIX}*" oifname != {w} drop',
        # выключенный сервер (режим хоста, С7): его клиенты — никуда, раньше любых решений. И тот, что в names: выключены
        # оба сервера — набору нужен интерфейс клиентов, им остаётся awg0, и он закрыт (этап 2.3, часть 1б)
        *(f'\t\tiifname "{c}" reject with icmp type admin-prohibited' for c in ifaces(closed_ifaces)),
        # пакет, который conntrack счёл неверным (FIN и ACK соединения, чью запись убрали: переезд, откат, смена пути), NAT
        # не подменяет — он уходил с адресом клиента, и ответа на него нет (проверка Ф, Ф2-10: стенд — только такие)
        f'\t\tiifname {w} oifname != {w} ct state invalid drop',
        # с выхода к клиентам — только ответы (Ч3б.10): программа выхода SOCKS5 повторяет клиенту последние данные, а запись
        # соединения уже убрали (смена пути, ctflush) — ядро заводило новую, «от сайта к клиенту», без подмены адреса, и
        # пакеты клиента шли по ней «Напрямую» со своим внутренним адресом: соединение висело минутами, а не начиналось заново
        f'\t\tiifname "{config.IFACE_PREFIX}*" oifname {w} ct state new drop',
        # «Клиенты видят друг друга» выключено (проверка Ф, Ф1-04): клиент к клиенту этого сервера — отказ. В режиме
        # контейнера это решает страж входа (такой трафик в маршрутизатор не приходит). Два сервера на хосте (этап 2.2):
        # клиент AmneziaWG к клиенту WireGuard и обратно — отказ всегда (2А), к своим — по настройке своего протокола
        *(() if link else _c2c_lines(names, c2c)),
        # к адресам клиентов — только в интерфейс клиентов, никогда наружу (Ц2-02: DNS на сервере и посредник без awg0)
        *((f'\t\tiifname {w} ip daddr {{ {", ".join(sorted(set(own_nets)))} }} oifname != {w} '
           "reject with icmp type admin-prohibited",) if own_nets else ()),
        # служебный адрес облака (169.254.169.254): link-local входит в local4 и шёл бы с самого сервера при любом выходе
        f'\t\tiifname {w} ip daddr {LINK_LOCAL} reject with icmp type admin-prohibited',
        *(f'\t\tiifname {w} ip daddr {a} reject with icmp type admin-prohibited' for a in CLOUD_ADDRS),
        # «только для самого сервера» (127.0.0.0/8): Docker до 28 перенаправляет и порты, опубликованные на 127.0.0.1
        # (`-p 127.0.0.1:5432:5432`), с любого интерфейса — клиент VPN, пославший пакет на 127.0.0.1, доходил до такой
        # службы на сервере «на хосте» (Т3). После перенаправления адрес уже контейнера — смотрим исходный
        f'\t\tiifname {w} ct original ip daddr 127.0.0.0/8 reject with icmp type admin-prohibited',
        # «DNS на сервере» (Л2.06): DoT и DoQ (853) клиентов — отказ к любому адресу. Android с «Частным DNS:
        # автоматически» иначе находил DoT у второго DNS конфига (1.1.1.1) и спрашивал мимо сервера; с отказом он сразу
        # переходит на обычный DNS (порт 53), который перехватывает c_dns
        *((f'\t\tiifname {ifm(dns_ifs)} tcp dport 853 reject with tcp reset',
           f'\t\tiifname {ifm(dns_ifs)} udp dport 853 reject') if dns_ifs else ()),
        *_docker_lines(dock_who, (docker or {}).get("dns") or ()),
        # пакет с меткой перенаправления в посредника пересылается — значит, перенаправлен не был (П2): никуда
        f'\t\tiifname {w} meta mark {config.SNIFF_MARK:#x} reject with icmp type admin-prohibited',
        f"\t\tmeta mark {config.MARK_BLOCK:#x} reject with icmp type admin-prohibited",
        # биты номера правила из вердикта QUIC снимает q_lab; дошли сюда — метка выхода не та, что у ip rule
        f'\t\tiifname {w} meta mark & {bits:#x} != 0x0 reject with icmp type admin-prohibited',
        # страховка: пакет с меткой выхода уходит не в туннель (ip rule этой метки ещё нет или уже нет —
        # основная таблица) — отказ, а не путь мимо выхода
        f'\t\tmeta mark & {EXIT_MASK:#x} == {config.MARK_BASE:#x} oifname != "{config.IFACE_PREFIX}*" '
        "reject with icmp type admin-prohibited",
        *_addr_guard(addrs, "reject with icmp type admin-prohibited"),
    ]
    for u in tuns:
        ifn = f"{config.IFACE_PREFIX}{u['num']}"
        fwd += [_mss(f'oifname "{ifn}"', u), _mss(f'iifname "{ifn}"', u)]
    fwd.append("\t}")
    out.append("\n".join(fwd))
    out.extend(_limit_chains(wg_iface, limits, labels, bool(sox), shared))
    if sox:
        out += sox_chains(wg_iface, sox, sox_reject)

    if quic:
        # первые пакеты новых соединений QUIC клиентов с правилами по доменам — в очередь ядра
        # (sniproxy.py); соединение с решением в conntrack берёт метку оттуда. Приоритет раньше
        # c_prerouting: её строка выше видит метку вердикта
        take, skip = (sorted(ip for ip, n in client_map.items() if (n in marks) is x) for x in (True, False))
        queue = f"queue num {config.QUIC_QUEUE} bypass"
        sets = {"q_skip": skip} if "p_global" in marks else {"q_take": take}
        lines = [("ip saddr != @q_skip " if "p_global" in marks else "ip saddr @q_take ") + queue]
        if by_proto or lan:
            # у протоколов свои общие политики: сначала личные (обе стороны), потом сети за клиентами, протокол и общая AmneziaWG
            sets = {"q_skip": skip, "q_take": take}
            lines = [f"ip saddr @q_take {queue}", "ip saddr @q_skip return",
                     *(f"{who}{queue if n in marks else 'return'}" for who, n in [*lan, *by_proto]),
                     *([queue] if "p_global" in marks else [])]
        quic_who = "".join(f"\t\t{x}\n" for x in lines)
        for sname, elems in sets.items():
            out.append(f"\tset {sname} {{\n\t\t{key}\n"
                       + (f"\t\telements = {{ {', '.join(elems)} }}\n" if elems else "") + "\t}")
        keep = 0xFFFFFFFF ^ config.QUIC_CT_BIT
        # Чужая метка до нас (wg-quick с полным туннелем: `meta mark set ct mark` в premangle) — не решение: c_prerouting
        # принял бы её как решение очереди, а решение для остановленного выхода ушло бы мимо него (проверка исправлений)
        # Решение из conntrack — только если его путь ещё есть: метка выхода, который остановили, без
        # своего ip rule пошла бы по основной таблице, то есть мимо выхода напрямую. Такой поток QUIC
        # дальше блокируется (строка блока QUIC в политике), и браузер переходит на TCP.
        live = sorted({mark_for(n) for n in up_nums} | {addr_mark(k) for k in addrs}
                      | {config.QUIC_PASS_MARK, config.QUIC_DIRECT_MARK, config.MARK_BLOCK})
        restore = ", ".join(f"{m | config.QUIC_CT_BIT:#x}" for m in live)
        out.append(f"""\tchain c_quic {{
\t\ttype filter hook prerouting priority mangle + 5; policy accept;
\t\tiifname != {w} return
\t\tudp dport != 443 return
\t\tip daddr @local4 return
{closed}\t\tmeta mark set 0x0
\t\tct mark {{ {restore} }} meta mark set ct mark & {keep:#x} accept
\t\tct state != new return
{quic_who}\t}}""")

    if marks:
        # TCP 80/443 клиентов с правилами по доменам — в sniproxy.py на адресе сервера в туннеле. redirect ведёт на адрес
        # того интерфейса, куда пришёл пакет, — посредник слушает адрес каждого протокола (режим хоста, этап 2.3, часть 1в;
        # до неё со второго интерфейса — dnat на адрес AmneziaWG: выключенный AmneziaWG уносил и посредника WireGuard)
        sn = [f"\t\tiifname \"{n}\" meta mark {config.SNIFF_MARK:#x} meta l4proto tcp redirect to :{int(sniff_port)}"
              for n in names]
        out.append("\tchain c_sniff {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"
                   + "\n".join(sn) + "\n\t}")
        # соединения sniproxy.py без совпадения по домену: обычные правила политики клиента
        # (метка политики → цепочка q_*; смена метки в type route — новый выбор маршрута). Путь выбирается один раз, первым
        # пакетом, и остаётся в conntrack (c_pin): метка у сокета — номер политики, а её сменяет любая правка правил, выход,
        # который лёг, перенос балансировкой — открытые соединения с прежним номером молча пропадали (c_guard_post), а
        # доставшийся другому номер повёл бы их чужим путём. Кому путь сменили, того посредник обрывает сам (drop). Только
        # метки панели: на сервере «на хосте» в conntrack пишут и чужие программы
        oq = lambda o: "oq" + out_chain(o)[1:]          # o_u1 → oq_u1, ob_u1 → oqb_u1, o_direct → oq_direct
        if not host_nft:
            by_mark = "\t\tmeta mark vmap { " + ", ".join(f"{m:#x} : goto q_{n}" for n, m in marks.items()) + " }\n"
        else:
            by_mark, tree = _pick("cm_", "meta mark", [(m, f"{m:#x}", f"q_{n}") for n, m in marks.items()])
            out += tree
        out.append(f"""\tchain c_output {{
\t\ttype route hook output priority mangle; policy accept;
\t\tmeta mark {config.SNIFF_OUT_BASE:#x}-{config.QUIC_PASS_MARK - 1:#x} ct state established ct mark {config.MARK_BASE:#x}-{config.ADDR_MARK_BASE + 0xFF:#x} goto c_pin
{by_mark}\t}}
\tchain c_pin {{
\t\tct mark {config.DIRECT_CT_MARK:#x} meta mark set 0x0 accept
\t\tmeta mark set ct mark accept
\t}}""")
        for n in marks:
            out.append(_policy_chain("q_" + n, policies[n], available, False, oq).replace(
                f"\tchain q_{n} {{", f"\tchain q_{n} {{\n\t\tip daddr @local4 goto oq_direct", 1))
        pin = lambda m, ct=None: f"\t\tmeta mark set {m:#x} ct mark set {ct or m:#x} accept"
        out.append(f"\tchain oq_direct {{\n{pin(0, config.DIRECT_CT_MARK)}\n\t}}")
        out.append("\tchain oq_block {\n\t\treject with tcp reset\n\t}")
        for k in addr_ks:
            out.append(f"\tchain oq_a{k} {{\n{pin(addr_mark(k))}\n\t}}" if k in addrs
                       else f"\tchain oq_a{k} {{\n\t\treject with tcp reset\n\t}}")
        for u in sorted(upstreams, key=lambda x: x["num"]):
            out.append(f"\tchain oq_u{u['num']} {{\n{pin(mark_for(u['num']))}\n\t}}")
        for n in alive:
            out.append(_sticky_chain(f"oqb_u{n}", n, alive))
        # MSS clamp для соединений sniproxy.py: они локальные (output), а не транзитные, поэтому
        # правило из c_forward их не видит — без него SYN объявит MSS 1460 под MTU туннеля ~1280
        mss = [_mss(f'oifname "{config.IFACE_PREFIX}{u["num"]}"', u) for u in tuns]
        if mss:
            out.append("\tchain c_mss_out {\n\t\ttype filter hook postrouting priority mangle; policy accept;\n"
                       + "\n".join(mss) + "\n\t}")

    # та же страховка для своих соединений сервера (sniproxy.py, dnsproxy.py, проверки выходов): метка выхода
    # мимо туннеля — в никуда; метка политики sniproxy.py, которой нет в c_output (его настройки и nftables на миг
    # разошлись), — тоже, а не основная таблица. В hook postrouting, а не output: в output имя интерфейса —
    # прежний путь, до того как c_output (type route) сменил метку и маршрут; reject там нельзя — только drop
    out.append("\tchain c_guard_post {\n\t\ttype filter hook postrouting priority filter; policy accept;\n"
               f'\t\tmeta mark & {EXIT_MASK:#x} == {config.MARK_BASE:#x} oifname != "lo" '
               f'oifname != "{config.IFACE_PREFIX}*" drop\n'
               # все метки политик sniproxy.py, а не только первые 256 (у сотен клиентов со своими правилами их больше)
               f"\t\tmeta mark {config.SNIFF_OUT_BASE:#x}-{config.QUIC_PASS_MARK - 1:#x} drop\n"
               # номер ограничения скорости в метке сокета sniproxy.py, который не сняла rl_lab (набор без неё): с ним
               # метка выхода не совпала бы с ip rule — соединение ушло бы мимо выхода. Только метки панели: на сервере
               # «на хосте» здесь и пакеты других программ (Tailscale метит свои 0x40000 и 0x80000)
               f"\t\t{_own_lim()} drop\n\t}}")

    if addrs:
        # «Напрямую — адрес»: подмена адреса отправителя раньше MASQUERADE сервера (iptables, srcnat): для соединения
        # действует первая цепочка, сделавшая NAT. Только по меткам панели — пакеты других программ сюда не попадают
        nat = []
        for k, a in sorted(addrs.items()):
            to = f"snat to {a['ip']}" if a.get("nat") == "snat" else "masquerade"
            nat.append(f'\t\tmeta mark {addr_mark(k):#x} oifname "{a["dev"]}" {to}')
        out.append("\tchain c_addr_nat {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n"
                   + "\n".join(nat) + "\n\t}")
    # после подмены адреса: пакет с меткой адреса ушёл не через свой интерфейс или (на хосте) не с этим адресом —
    # в никуда, а не с адреса системы. Номер адреса без пути — тоже (его метку ставит только панель)
    out.append("\tchain c_addr_post {\n\t\ttype filter hook postrouting priority srcnat + 1; policy accept;\n"
               + "\n".join(_addr_guard(addrs, "drop", post=True)) + "\n\t}")

    if dns_rules:
        # к адресу DNS на сервере (у каждого интерфейса — его сервера); у всех один — одной строкой, как до 1.27.0. И запрос
        # к самому этому адресу (Ч1б.01): решает первая цепочка, сделавшая NAT, — иначе чужое перенаправление порта 53 на
        # этом сервере уводило бы его мимо программы и выхода клиента
        dns = "\n".join(f'\t\t{c}{p} dport 53 dnat to {a}:53'
                        for c, a in dns_rules for p in ("udp", "tcp"))
        out.append(f"\tchain c_dns {{\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n{dns}\n\t}}")
        if host_nft:
            # порт 53 этого сервера может держать своя программа DNS владельца (AdGuard Home, dnsmasq: кто первый запустился, того и
            # порт — Ю2.10, владелец 2026-12-25): имена клиентов ей не достаются. Открыт он клиентам, только пока на нём слушает
            # программа панели, — это решает она (dns_open, Engine._dns_gate), а в самом наборе, и «до панели» тоже, — закрыт
            out.append(f"\tchain {DNS_ON} {{\n\t}}")
            out.append("\tchain c_dns_in {\n\t\ttype filter hook input priority filter - 2; policy accept;\n"
                       f"\t\tiifname {w} udp dport 53 jump {DNS_ON}\n\t\tiifname {w} tcp dport 53 jump {DNS_ON}\n"
                       f"\t\tiifname {w} udp dport 53 reject\n\t\tiifname {w} tcp dport 53 reject with tcp reset\n\t}}")

    if link:
        out += link_chains(names[0], link)
    elif nets := private_behind(behind, own_nets):
        # «Напрямую» из сети за клиентом: NAT сервера бывает только для его подсети (PostUp с «-s»), и с частным адресом компьютера ответ не
        # вернулся бы. Подмены выходов и адресов — раньше (srcnat - 1), внутренние сети видят адрес как есть
        out.append("\tchain c_lan_nat {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
                   f'\t\tip saddr {{ {", ".join(nets)} }} ip daddr != {{ {", ".join(LOCAL_NETS)} }} oifname != "{config.IFACE_PREFIX}*" masquerade\n\t}}')

    post = ["\tchain c_postrouting {",
            "\t\ttype nat hook postrouting priority srcnat - 1; policy accept;"]
    for u in tuns:
        if not u.get("snat"):
            continue
        ifn = f"{config.IFACE_PREFIX}{u['num']}"
        # адрес туннеля не назначаем на интерфейс (он часто пересекается с подсетью
        # наших же клиентов 10.8.1.0/24), а подставляем через SNAT
        post.append(f'\t\toifname "{ifn}" snat to {u["snat"]}')
    post.append("\t}")
    out.append("\n".join(post))

    # сброс от самого ядра: программа панели (посредник, DNS на сервере) и туннель перезапустились вместе, сайт шлёт дальше, а сокета уже
    # нет. У такого пакета метки нет, и он уходил основной таблицей — мимо выхода, с адресом туннеля (этап 3.1, часть 4; так было и до
    # 1.27.0). Чьё это соединение, видно по адресу туннеля, которым оно подменено: сброс — туда же, и сайт его получает. Отказ панели
    # клиенту (reject) сюда не попадает: у него ct state related. Так же — ошибки ICMP самого сервера сайту («пакет велик», «узла нет»;
    # Я1а.10): мимо выхода хостинг видел адрес сайта, а сайт ошибки не получал и слал большие пакеты дальше. Только в сторону сайта
    # (ct direction original): такая же ошибка клиенту о его пакете — у того же соединения, и её место у клиента
    marks_of = {ip: mark_for(n) for n, ip in sorted(late, reverse=True)}
    if marks_of:
        out.append("\tchain c_late {\n\t\ttype route hook output priority mangle - 2; policy accept;\n"
                   + "\n".join(f"\t\tmeta mark 0x0 {what} ct reply ip daddr {ip} meta mark set {m:#x}"
                               for ip, m in sorted(marks_of.items(), key=lambda x: x[1])
                               for what in ("tcp flags & rst == rst ct state established",
                                            "meta l4proto icmp ct state related ct direction original")) + "\n\t}")

    out.append("}")
    return "\n".join(out) + "\n"
