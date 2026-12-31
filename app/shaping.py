"""Ограничение скорости: очереди tc (HTB) на интерфейсах сервера AWG. Только генерация команд —
запускает их движок (Engine._sync_shaping) в сети сервера AWG.

Где ограничиваем:
  * клиенты — на интерфейсе клиентов (awg0): через него идёт весь трафик клиента, куда бы он ни
    уходил дальше (выход AWG, SOCKS5, напрямую, sniproxy.py, DNS панели). Загрузка к клиенту —
    исходящая очередь awg0; отдача от клиента — входящий трафик awg0, перенаправленный на ifb awgq0
    (у входящего трафика очереди нет, а у ifb — обычная исходящая);
  * выход N — на его туннеле awgrN: отдача в выход — исходящая очередь awgrN, загрузка из выхода —
    вход awgrN через ifb awgqN.
Пакет после ifb возвращается в сеть как пришедший на исходный интерфейс: правила nftables, учёт
трафика и маршруты видят его так же, как без ограничения.

Дерево HTB клиентов: корень — общий лимит; при общем лимите у каждого клиента свой класс с равной
гарантированной долей (свободное занимают те, кто качает), без общего — классы только у клиентов
с личным лимитом. Класс по умолчанию — остальные адреса. В листьях fq_codel: под нагрузкой не
растёт задержка. Класс клиента выбирает фильтр u32 с хеш-таблицей по последнему байту адреса —
поиск не зависит от числа клиентов.

Все наши корневые очереди — с главным номером HANDLE: по нему чужие очереди не трогаются.

По протоколам (1.27.0, этап 2.3, часть 3; макет Р4, устройство С12): у каждого протокола свой общий лимит клиентов и свои
клиенты в нём — общий лимит одного протокола никогда не держит клиентов другого.
  * режим хоста — у каждого сервера свой интерфейс клиентов: своё дерево на нём (awg0 — как до 1.27.0, тот же текст; awgw0
    — такое же) и свой ifb для отдачи (awgq0 и awgqw0 — ifb_of);
  * маршрутизатор (режим контейнера) — клиенты всех протоколов приходят по одной связи: одно дерево на ней, под корнем — по
    «ветке» на протокол (класс PROTO_MINOR + номер протокола со своим общим лимитом), в ветке — его клиенты и класс «прочих
    адресов его подсети» (PROTO_REST_MINOR + номер). Клиента выбирает тот же фильтр по последнему байту адреса, адрес его
    подсети без своего класса — фильтр подсети (SUBNET_PRIO): клиент, появившийся между проходами, всё равно в своей ветке.
    Без общего лимита ветка не ограничивает; протокол без лимитов вовсе ветки не получает — его трафик в классе
    по умолчанию, как у всех без ограничения.

Клиент из нескольких устройств (#88; этап 3.2, часть 3б): класс — один на клиента, фильтр — на каждый адрес: устройства делят предел
точно. Устройства на разных протоколах стоят в разных очередях — их предел делит engine/split.py, меняя классы на ходу (change);
какие — plan_groups, split.

Сети за клиентом (роутер со своей сетью, второй адрес; app/behind.py) — в его же классе: свой фильтр на каждую, узкие первыми.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import NamedTuple

HANDLE = "7a77"            # главный номер наших корневых qdisc (hex)
CLASS = int(HANDLE, 16) << 16      # classid: CLASS + номер класса
IFB_PREFIX = "awgq"        # awgq0 — вход awg0 (отдача клиентов), awgqN — вход выхода awgrN
MIN_MBIT = 0.1
MAX_MBIT = 100_000         # 100 Гбит/с: и предел ввода, и «без общего лимита» у корня дерева
DEFAULT_MINOR = 2          # класс по умолчанию; клиенты — с CLIENT_MINOR
CLIENT_MINOR = 0x100
HASH_HT = 2                # номер хеш-таблицы u32
PROTO_MINOR = 0x10         # ветка протокола на связи маршрутизатора: 0x10 + его номер в protos.PROTOS
PROTO_REST_MINOR = 0x20    # в ветке — адреса подсети протокола без своего класса
LAN_PRIO = 15              # сети за клиентами — после самих клиентов (prio 10): у клиента свой класс
SUBNET_PRIO = 20           # фильтры подсетей — последними


def ifb_for(num: int) -> str:
    """ifb для входящего трафика: 0 — интерфейс клиентов, N — выход N."""
    return f"{IFB_PREFIX}{int(num)}"


def ifb_of(dev: str, main: str) -> str | None:
    """ifb отдачи клиентов, пришедших на dev: главный интерфейс клиентов цели (связь маршрутизатора, awg0 на хосте) —
    awgq0, как до 1.27.0; другой интерфейс сервера на хосте — «awgq» + его имя без «awg» (awgw0 → awgqw0: буква после
    «awgq» — не номер выхода, ifb_source). Другое имя — None (такого интерфейса клиентов нет; отдачу не ограничивать)."""
    if dev == main:
        return ifb_for(0)
    rest = dev[3:] if dev.startswith("awg") else ""
    if not rest or rest[0].isdigit() or len(IFB_PREFIX + rest) > 15:
        return None
    return IFB_PREFIX + rest


def server_of_ifb(ifb: str) -> str | None:
    """Обратное ifb_of для интерфейса сервера: awgqw0 → awgw0. awgq0 и awgqN (выходы) — не сюда: None."""
    rest = ifb[len(IFB_PREFIX):] if ifb.startswith(IFB_PREFIX) else ""
    return "awg" + rest if rest[:1].isalpha() and rest.isalnum() else None


def mbit(v) -> float | None:
    """Значение из настроек → Мбит/с или None (без ограничения)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return float(v) if MIN_MBIT <= v <= MAX_MBIT else None


def _rate(m: float) -> str:
    return f"{max(1, int(round(m * 1000)))}kbit"


def _bytes(m: float) -> int:
    return int(m * 1_000_000 / 8)


def _sizes(rate: float, ceil: float) -> tuple[int, int]:
    # burst — 10 мс на полной скорости, не меньше 64 КБ: пакеты GSO у туннелей бывают до 64 КБ,
    # и с маленьким burst класс не добирал бы до своей скорости
    return max(_bytes(ceil) // 100, 65536), max(1514, min(_bytes(rate) // 10, 60000))


def _class(dev: str, parent: str, minor: int, rate: float, ceil: float) -> str:
    b, q = _sizes(rate, ceil)
    return (f"class add dev {dev} parent {parent} classid {HANDLE}:{minor:x} htb rate {_rate(rate)} "
            f"ceil {_rate(ceil)} burst {b} cburst {b} quantum {q}")


def _leaf(dev: str, minor: int) -> str:
    return f"qdisc add dev {dev} parent {HANDLE}:{minor:x} fq_codel"


class Queue(NamedTuple):
    """Класс клиента из устройств в дереве одного протокола: rate и ceil — Мбит/с, с которыми он поставлен (ceil — не больше общего
    лимита протокола)."""
    dev: str
    parent: str
    minor: int
    rate: float
    ceil: float


def change(q: Queue, ceil: float) -> str:
    """Другой предел стоящему классу: его очередь и пакеты в ней остаются."""
    return _class(q.dev, q.parent, q.minor, min(q.rate, ceil), ceil).replace("class add", "class change", 1)


def _people(caps: dict[str, float | None], own: dict[str, str], limited: bool) -> list[tuple[str | None, list[str], float | None]]:
    """Кому нужен свой класс: [(номер клиента из устройств | None, его адреса, личный лимит)], по младшему адресу. own — {адрес: номер
    клиента}; limited — только с личным лимитом (общего нет)."""
    out: dict[str, tuple] = {}
    for ip in sorted(caps, key=lambda ip: int(ipaddress.IPv4Address(ip))):
        if caps[ip] or not limited:
            out.setdefault(own.get(ip, ip), (own.get(ip), [], caps[ip]))[1].append(ip)
    return list(out.values())


def client_tree(dev: str, total: float | None, caps: dict[str, float | None], key: str, own: dict | None = None,
                found: list | None = None, lan=()) -> list[str]:
    """Команды tc -batch для дерева клиентов на dev. total — общий лимит (Мбит/с) или None;
    caps — {IP клиента: личный лимит или None}; key — "dst" (загрузка к клиенту) или "src" (отдача).
    Пустой список — ограничивать нечего. own — {IP: номер клиента из устройств}: класс у них один; found — сюда их классы с личным
    лимитом: (номер, адреса, лимит, Queue). lan — [(сеть, IP клиента)]: сети за клиентами."""
    if not total and not any(caps.values()):
        return []
    root = total or MAX_MBIT
    # при общем лимите — класс у каждого клиента (равная доля), без него — только у ограниченных
    members = _people(caps, own or {}, not total)
    share = root / (len(members) + 1)
    off = 16 if key == "dst" else 12
    cmds = [f"qdisc add dev {dev} root handle {HANDLE}: htb default {DEFAULT_MINOR:x}",
            _class(dev, f"{HANDLE}:", 1, root, root),
            _class(dev, f"{HANDLE}:1", DEFAULT_MINOR, share, root), _leaf(dev, DEFAULT_MINOR)]
    if not members:
        return cmds
    flt = f"filter add dev {dev} parent {HANDLE}: protocol ip prio 10"
    cmds += [f"{flt} u32",
             f"{flt} handle {HASH_HT}: u32 divisor 256",
             f"{flt} u32 ht 800:: match u32 0 0 hashkey mask 0x000000ff at {off} link {HASH_HT}:"]
    at: dict[str, int] = {}
    for i, (cid, ips, cap) in enumerate(members):
        minor = CLIENT_MINOR + i
        at.update(dict.fromkeys(ips, minor))
        ceil = min(cap or root, root)
        cmds += [_class(dev, f"{HANDLE}:1", minor, min(share, ceil), ceil), _leaf(dev, minor)]
        cmds += [_match(flt, ip, key, minor) for ip in ips]
        if cid and cap and found is not None:
            found.append((cid, ips, cap, Queue(dev, f"{HANDLE}:1", minor, min(share, ceil), ceil)))
    return cmds + _lans(dev, lan, at, key, DEFAULT_MINOR)


def _lans(dev: str, lan, at: dict[str, int], key: str, rest: int) -> list[str]:
    """Фильтры сетей за клиентами: at — {IP клиента: его класс}; клиент без своего класса внутри чужой сети — в общем (rest)."""
    if not any(ip in at for _, ip in lan):
        return []
    return [f"filter add dev {dev} parent {HANDLE}: protocol ip prio {LAN_PRIO} u32 match ip {key} {net} flowid {HANDLE}:{at.get(ip, rest):x}"
            for net, ip in lan if net != f"{ip}/32" or ip not in at]


def _match(flt: str, ip: str, key: str, minor: int) -> str:
    return f"{flt} u32 ht {HASH_HT}:{int(ip.rsplit('.', 1)[1]):x}: match ip {key} {ip}/32 flowid {HANDLE}:{minor:x}"


def cap_tree(dev: str, m: float) -> list[str]:
    """Одно ограничение на весь интерфейс (выход)."""
    return [f"qdisc add dev {dev} root handle {HANDLE}: htb default 1",
            _class(dev, f"{HANDLE}:", 1, m, m), _leaf(dev, 1)]


def redirect(dev: str, ifb: str) -> list[str]:
    """Входящий трафик dev → ifb (там его ограничивает исходящая очередь ifb)."""
    return [f"qdisc add dev {dev} handle ffff: ingress",
            f"filter add dev {dev} parent ffff: protocol all prio 1 matchall action mirred egress redirect dev {ifb}"]


def proto_tree(dev: str, branches: list[tuple[int, str | None, float | None, dict[str, float | None]]],
               key: str, own: dict | None = None, found: list | None = None, lan: dict | None = None) -> list[str]:
    """Команды tc -batch для связи маршрутизатора: клиенты нескольких протоколов на одном dev, у каждого протокола своя
    ветка (С12). branches — [(номер протокола, его подсеть, общий лимит или None, {IP клиента: личный лимит или None})];
    ветка — только у протокола, где есть что ограничивать. key — "dst" (загрузка) или "src" (отдача). Пустой список —
    ограничивать нечего. Корень не ограничивает: ветки не делят один предел, каждая держит свой. own, found — как у client_tree;
    lan — сети за клиентами, {номер протокола: [(сеть, IP клиента)]}."""
    live = [(no, net, total, caps) for no, net, total, caps in branches if total or any(caps.values())]
    if not live:
        return []
    cmds = [f"qdisc add dev {dev} root handle {HANDLE}: htb default {DEFAULT_MINOR:x}",
            _class(dev, f"{HANDLE}:", DEFAULT_MINOR, MAX_MBIT, MAX_MBIT), _leaf(dev, DEFAULT_MINOR)]
    flt = f"filter add dev {dev} parent {HANDLE}: protocol ip prio 10"
    off = 16 if key == "dst" else 12
    hashed, subnets, n = [], [], 0
    for no, net, total, caps in live:
        top, rest = PROTO_MINOR + no, PROTO_REST_MINOR + no
        root = total or MAX_MBIT
        # при общем лимите — класс у каждого клиента протокола (равная доля), без него — только у ограниченных
        members = _people(caps, own or {}, not total)
        share = root / (len(members) + 1)
        cmds += [_class(dev, f"{HANDLE}:", top, root, root),
                 _class(dev, f"{HANDLE}:{top:x}", rest, share, root), _leaf(dev, rest)]
        at: dict[str, int] = {}
        for cid, ips, cap in members:
            minor = CLIENT_MINOR + n
            n += 1
            at.update(dict.fromkeys(ips, minor))
            ceil = min(cap or root, root)
            cmds += [_class(dev, f"{HANDLE}:{top:x}", minor, min(share, ceil), ceil), _leaf(dev, minor)]
            hashed += [_match(flt, ip, key, minor) for ip in ips]
            if cid and cap and found is not None:
                found.append((cid, ips, cap, Queue(dev, f"{HANDLE}:{top:x}", minor, min(share, ceil), ceil)))
        subnets += _lans(dev, (lan or {}).get(no) or (), at, key, rest)
        if net:
            subnets.append(f"filter add dev {dev} parent {HANDLE}: protocol ip prio {SUBNET_PRIO} u32 "
                           f"match ip {key} {net} flowid {HANDLE}:{rest:x}")
    if hashed:
        cmds += [f"{flt} u32",
                 f"{flt} handle {HASH_HT}: u32 divisor 256",
                 f"{flt} u32 ht 800:: match u32 0 0 hashkey mask 0x000000ff at {off} link {HASH_HT}:", *hashed]
    return cmds + subnets


def plan(wg_iface: str, total: dict, clients: dict[str, dict], exits: list[dict]) -> dict:
    """Один интерфейс клиентов (как до 1.27.0; демо и подделки тестов): total — {"down", "up"} в Мбит/с (общий лимит
    клиентов); clients — {IP: {"down", "up"}}; exits — [{"num", "iface", "down", "up"}] запущенных выходов."""
    return plan_groups([{"dev": wg_iface, "ifb": ifb_for(0), "no": 0, "net": None, "total": total,
                         "clients": clients}], exits)


def plan_groups(groups: list[dict], exits: list[dict]) -> dict:
    """Что должно стоять на интерфейсах (этап 2.3, часть 3: по протоколам).

    groups — по протоколу с клиентами: {"dev" — интерфейс, куда приходят его клиенты; "ifb" — ifb его отдачи (ifb_of; None
    — не ограничивать); "no" — номер протокола; "net" — его подсеть, когда на dev клиенты нескольких протоколов (связь
    маршрутизатора; None — интерфейс только его, сервер на хосте); "total" — {"down", "up"} Мбит/с; "clients" — {IP: {"down",
    "up"}}, у устройства клиента из нескольких ещё "of" — его номер и "on" — включено ли; "lan" — [(сеть, IP)]: сети за клиентами. exits — [{"num", "iface", "down", "up"}]
    запущенных выходов.
    → {"roots": {интерфейс: [команды]}, "ingress": {интерфейс: ifb}}: корневые очереди (на ifb тоже) и перенаправления
    входящего трафика. Ничего не задано — пустые словари. Есть клиент с личным лимитом на двух протоколах и больше — ещё "split":
    {(номер клиента, "down" | "up"): (лимит, [Queue, …])} — чей предел делить (engine/split.py); выключенные устройства не в счёт."""
    roots: dict[str, list[str]] = {}
    ingress: dict[str, str] = {}
    by_dev: dict[str, list[dict]] = {}
    for g in groups:
        by_dev.setdefault(g["dev"], []).append(g)

    def lim(g, d):
        tot = g.get("total") if isinstance(g.get("total"), dict) else {}
        return mbit(tot.get(d)), {ip: mbit((c or {}).get(d)) for ip, c in (g.get("clients") or {}).items()}

    each = [(ip, c) for g in groups for ip, c in (g.get("clients") or {}).items() if (c or {}).get("of")]
    own, live = {ip: c["of"] for ip, c in each}, {ip for ip, c in each if c.get("on", True)}
    found: dict[str, list] = {"down": [], "up": []}
    for dev, gs in by_dev.items():
        ifb = gs[0].get("ifb")
        if len(gs) == 1 and not gs[0].get("net"):
            lan = gs[0].get("lan") or ()
            down = client_tree(dev, *lim(gs[0], "down"), "dst", own, found["down"], lan)
            up = client_tree(ifb, *lim(gs[0], "up"), "src", own, found["up"], lan) if ifb else []
        else:
            lans = {g["no"]: g.get("lan") for g in gs}
            down = proto_tree(dev, [(g["no"], g.get("net"), *lim(g, "down")) for g in gs], "dst", own, found["down"], lans)
            up = proto_tree(ifb, [(g["no"], g.get("net"), *lim(g, "up")) for g in gs], "src", own, found["up"], lans) if ifb else []
        if down:
            roots[dev] = down
        if up:
            roots[ifb] = up
            ingress[dev] = ifb
    for e in exits:
        dev = e["iface"]
        if mbit(e.get("up")):
            roots[dev] = cap_tree(dev, mbit(e["up"]))
        if mbit(e.get("down")):
            ifb = ifb_for(e["num"])
            roots[ifb] = cap_tree(ifb, mbit(e["down"]))
            ingress[dev] = ifb
    split: dict[tuple[str, str], tuple] = {}
    for way, rows in found.items():
        for cid, ips, cap, q in rows:
            if live & set(ips):
                split.setdefault((cid, way), (cap, []))[1].append(q)
    split = {k: v for k, v in split.items() if len(v[1]) > 1}
    return {"roots": roots, "ingress": ingress, **({"split": split} if split else {})}


def digest(cmds: list[str]) -> str:
    return hashlib.sha256(json.dumps(cmds).encode()).hexdigest()[:16]


def parse_qdiscs(text: str) -> tuple[set[str], set[str]]:
    """`tc -j qdisc show` → (интерфейсы с нашей корневой очередью, интерфейсы с очередью ingress)."""
    try:
        items = json.loads(text or "[]")
    except ValueError:
        return set(), set()
    ours, ing = set(), set()
    for q in items if isinstance(items, list) else []:
        if not isinstance(q, dict) or not isinstance(q.get("dev"), str):
            continue
        if q.get("kind") == "ingress":
            ing.add(q["dev"])
        elif q.get("root") and q.get("handle") == HANDLE + ":":
            ours.add(q["dev"])
    return ours, ing
