"""Исходящие адреса сервера (1.25.0): с какого IPv4 сервера уходит «Напрямую» и с какого он подключается к выходам.

В панели выход «Напрямую» бывает с адресом: «Напрямую — 198.51.100.7». В памяти панели (Store.state, проверки, движок)
это одна строка "direct@198.51.100.7" в поле выхода; просто "direct" — основной исходящий адрес сервера
(settings.out_main: пусто — адрес системы, иначе один из дополнительных settings.out_hosts); "direct@system" — адрес
системы, когда основным выбран дополнительный.

На диске (state.json) и в резервной копии — как поймёт панель до 1.25.0: в поле выхода "direct", адрес — рядом, в поле
«<поле>_src» (to_disk / from_disk). Прежний выпуск, запущенный на этих файлах, не знает «_src» и ведёт всё по «Напрямую»
с адреса системы, а не в блок: неизвестный выход nftgen 1.24.0 превратил бы в «блок» (откат на 1.24.x, решение
владельца 2026-11-26), а clean_backup_state 1.24.0 и так выбрасывает незнакомые поля.

Подключение выхода к другому серверу (окно выхода, «Подключаться с адреса») — поле выхода "bind": пусто — основной
адрес, "system" или один из out_hosts. Адреса — свои у сервера: из копии не берутся (restore_state), а места, где в копии
стоит адрес, которого у этого сервера нет, переходят на основной (normalize)."""
from __future__ import annotations

import copy
import functools
import ipaddress
import re

from . import config, groups, protos
from .i18n import Msg

DIRECT = "direct"
PFX = "direct@"
SYSTEM = "system"
OUT_HOSTS_MAX = config.ADDR_MAX   # дополнительных исходящих адресов (столько номеров меток и таблиц маршрутов)
SUFFIX = "_src"


def ipv4(v) -> str | None:
    """Строка IPv4 в обычном виде или None."""
    if not isinstance(v, str):
        return None
    return _ipv4(v)


@functools.lru_cache(maxsize=1024)
def _ipv4(v: str) -> str | None:
    """Разбор запоминается: resolve и bind_of разбирают все исходящие адреса на каждый «Напрямую» каждого клиента и
    правила — на 1000 клиентах и 16 адресах это было 83 % времени ответа /api/state (проверка 1.25.0)."""
    try:
        return str(ipaddress.IPv4Address(v.strip()))
    except ValueError:
        return None


def valid(a) -> bool:
    """Годится как адрес «Напрямую — …» (по записи, без проверки, есть ли он у сервера): system или IPv4."""
    return a == SYSTEM or (isinstance(a, str) and ipv4(a) == a)


def split(v) -> tuple[str, str | None]:
    """«direct@a» → ("direct", "a"); всё остальное → (v, None)."""
    if isinstance(v, str) and v.startswith(PFX):
        return DIRECT, v[len(PFX):]
    return v, None


def is_direct(v) -> bool:
    return v == DIRECT or (isinstance(v, str) and v.startswith(PFX))


def out_hosts_of(st: dict, proto: str) -> list[str]:
    """«Дополнительные исходящие адреса» одного протокола (1.27.0, С10: свой список у каждого)."""
    v = protos.get(st, proto, "out_hosts")
    return [a for a in v if ipv4(a) == a] if isinstance(v, list) else []


def out_hosts(st: dict) -> list[str]:
    """Исходящие адреса машины — из списков всех протоколов (С10: в систему панель ставит адреса обоих списков; адрес
    остаётся, пока он есть хоть в одном). Их и выбирают в правилах, у выходов и бота: правило «для обоих» может выбрать
    любой адрес машины. Порядок — AmneziaWG, потом остальные."""
    out = []
    for p in protos.PROTOS:
        for a in out_hosts_of(st, p):
            if a not in out:
                out.append(a)
    return out[:OUT_HOSTS_MAX]


def main(st: dict, proto: str = "awg") -> str:
    """Основной исходящий адрес протокола: "" — адрес системы, иначе IPv4 из его списка. Он и есть «Напрямую» его клиентов —
    в правилах, «По умолчанию», резерве выхода и запросах DNS (Ч2б.03, этап 3.1: до него у всех был адрес AmneziaWG)."""
    m = protos.get(st, proto, "out_main") or ""
    return m if m in out_hosts_of(st, proto) else ""


# ------------------------------------------------------------------ «Напрямую» по протоколам (этап 3.1, часть 2; Ч2б.03)
TAG = "~"           # «выход~протокол» — выход в терминах настроек для клиентов протокола, чей основной адрес — не AmneziaWG


def tag(st: dict, out: str, proto: str) -> str:
    """Выход правила по доменам для клиентов протокола: «Напрямую» (и «Напрямую» резерва выхода) у них — со своего основного
    адреса. Правила по доменам идут в посредника и DNS строкой выхода, и по ней одной разбирается путь (Engine.resolve);
    строка — и ключ политики: у протоколов с разными адресами политики разные. Адреса одинаковые (почти у всех) — та же строка,
    что до этапа 3.1: ни правила, ни настройки программ у людей не меняются. Выбранному адресу и «Блокировать» пометка ни к чему."""
    if proto == "awg" or out == "block" or out.startswith(PFX) or main(st, proto) == main(st):
        return out
    return f"{out}{TAG}{proto}"


def untag(out: str) -> tuple[str, str | None]:
    """«выход~протокол» → (выход, протокол); без пометки — (выход, None)."""
    v, sep, p = out.rpartition(TAG)
    return (v, p) if sep and p in protos.PROTOS else (out, None)


def in_play(st: dict, ps=None) -> list[str]:
    """Протоколы, чьих клиентов касается место (ps; None — всех): только включённые — адрес выключенного сейчас ничей. Все
    выключены — AmneziaWG, как раньше."""
    ps = protos.PROTOS if ps is None else ps
    return [p for p in ps if protos.is_on(st, p)] or (["awg"] if "awg" in ps else list(ps)[:1])


# ------------------------------------------------------------------ где стоит выход
def of_default(st: dict, proto: str, what: Msg) -> Msg:
    """Подпись записи «По умолчанию» протокола: одна на всех — просто what; записей несколько — с именами тех включённых, кто по
    ней идёт («выход по умолчанию — AmneziaWG, SOCKS5»)."""
    if len(protos.routes(st)) < 2:
        return what
    ps = in_play(st, protos.followers(st)) if proto == "awg" else [proto]
    return Msg("ref.of_proto", what=what, proto=", ".join(protos.TITLE[p] for p in ps))


def _rule_slots(rule: dict, label, ps=None):
    yield rule, "outbound", label, ps
    yield rule, "balance_fb", label, ps
    yield rule, "quota_action", label, ps


def proto_slots(st: dict, proto_of=None):
    """Все поля выхода в состоянии: (объект, имя поля, подпись места — Msg или None, чьих клиентов касается — протоколы или
    None: любых). «По умолчанию» протокола (protos.routes) — его и тех, у кого своей записи нет; места клиента — его протокола
    (proto_of: ключ клиента → протокол; в состоянии его нет), клиента из устройств — протоколов всех его устройств."""
    from .store import Store
    devs = groups.by_client(st)
    for p, r in protos.routes(st):
        yield r, "default", of_default(st, p, Msg("ref.default")), protos.followers(st) if p == "awg" else [p]
    r = st.get("routing")
    if isinstance(r, dict):
        for i, rule in enumerate(r.get("rules") or []):
            if isinstance(rule, dict):
                yield from _rule_slots(rule, Store._rule_ref(rule, i), protos.rule_protos(rule))
    for u in st.get("upstreams") or []:
        if isinstance(u, dict):
            yield u, "fallback", Msg("ref.fallback", name=u.get("name") or ""), None
            yield u, "quota_action", Msg("ref.quota", name=u.get("name") or ""), None
    for pk, c in (st.get("clients") or {}).items():
        if not isinstance(c, dict):
            continue
        name = c.get("name") or str(pk)[:8]
        ps = tuple(dict.fromkeys(proto_of(d) or "awg" for d in devs.get(pk) or (pk,))) if proto_of is not None else None
        yield c, "outbound", Msg("ref.client", client=name), ps
        yield c, "balance_fb", Msg("ref.client", client=name), ps       # своя балансировка клиента (#93)
        for i, rule in enumerate(c.get("rules") or []):
            if isinstance(rule, dict):
                yield from _rule_slots(rule, Store._rule_ref(rule, i, name), ps)
    tg = (st.get("settings") or {}).get("telegram")
    if isinstance(tg, dict):
        yield tg, "via", Msg("ref.telegram"), ("awg",)      # свои запросы панели — с основного адреса AmneziaWG


def slots(st: dict):
    """proto_slots без протоколов: (объект, имя поля, подпись места)."""
    for o, f, label, _ in proto_slots(st):
        yield o, f, label


def pinned(st: dict) -> bool:
    """Есть ли в состоянии адреса «Напрямую — …» (в памяти или на диске)."""
    return any(isinstance(o.get(f), str) and o[f].startswith(PFX) for o, f, _ in slots(st)) or \
        any(isinstance(o, dict) and (f + SUFFIX) in o for o, f, _ in slots(st))


def to_disk(st: dict) -> dict:
    """Состояние для state.json и резервной копии: "direct@a" → "direct" и «<поле>_src»: "a". Без адресов — то же
    самое состояние (без копии): так почти у всех, а запись идёт на каждое изменение."""
    if not pinned(st):
        return st
    out = copy.deepcopy(st)
    for o, f, _ in slots(out):
        o.pop(f + SUFFIX, None)
        v, a = split(o.get(f))
        if a is not None:
            o[f], o[f + SUFFIX] = v, a
    return out


def from_disk(st: dict) -> dict:
    """Обратно: "direct" и «<поле>_src» → "direct@a" (в том же состоянии). «_src» у выхода, который не «Напрямую», и
    неверный адрес выбрасываются: остаётся основной адрес, как у панели до 1.25.0."""
    for o, f, _ in slots(st):
        a = o.pop(f + SUFFIX, None)
        if o.get(f) == DIRECT and valid(a):
            o[f] = PFX + a
    return st


def fold(st: dict, v: str, ps=None) -> str:
    """«Напрямую — основной адрес» записывается просто "direct": он и переезжает при смене основного. ps — чьих клиентов
    касается место (in_play). У них разные основные адреса — остаётся выбранный: «Напрямую» увело бы клиентов другого
    протокола на другой адрес."""
    _, a = split(v)
    if a is None:
        return v
    return DIRECT if {main(st, p) or SYSTEM for p in in_play(st, ps)} == {a} else v


def normalize(st: dict, moved: list | None = None) -> bool:
    """Привести адреса к тем, что есть у сервера: основной — "direct"; адрес, которого больше нет (убрали из списка,
    копия с другого сервера), — тоже "direct" (основной), а его место — в moved (для сообщения). Так же — адрес
    подключения выходов (bind) и «С какого адреса выходит сам сервер» (own_src). True — что-то поменялось."""
    moved = [] if moved is None else moved
    known = set(out_hosts(st))
    s = st.setdefault("settings", {})
    changed = False
    for p in protos.PROTOS:             # основной — из списка своего протокола
        sec = protos.section(st, p)
        if "out_main" in sec and (not sec["out_main"] or sec["out_main"] not in out_hosts_of(st, p)):
            protos.edit(st, p).pop("out_main")
            changed = True
    for o, f, label, ps in proto_slots(st):
        v, a = split(o.get(f))
        if a is None:
            continue
        if a != SYSTEM and a not in known:
            o[f] = DIRECT
            if label is not None:
                moved.append(label)
        else:
            o[f] = fold(st, o[f], ps)
        changed = changed or o[f] != PFX + a
    m = main(st)
    for u in st.get("upstreams") or []:
        if not isinstance(u, dict) or "bind" not in u:
            continue
        b = u["bind"]
        if b != SYSTEM and b not in known:
            if b:
                moved.append(Msg("ref.exit_bind", name=u.get("name") or ""))
            u.pop("bind")
            changed = True
        elif (b == SYSTEM and not m) or b == m:
            u.pop("bind")
            changed = True
    if "own_src" in s and (not s["own_src"] or s["own_src"] not in known):
        s.pop("own_src")
        changed = True
    return changed


def refs(st: dict, a: str, proto: str | None = None, proto_of=None) -> list[Msg]:
    """Где стоит исходящий адрес a (IPv4 или system): «Напрямую — a» в выборе выхода и подключение выходов. Основной
    адрес стоит и везде, где выбрано просто «Напрямую» (первая строка выбора), — у клиентов своего протокола. proto — только
    места, где «Напрямую» — основной адрес этого протокола (он сменится); подключение выходов и свои соединения сервера — у
    AmneziaWG."""
    m = main(st) or SYSTEM
    of = lambda ps: [proto] if proto and (ps is None or proto in ps) else [] if proto else in_play(st, ps)  # noqa: E731
    out = [label for o, f, label, ps in proto_slots(st, proto_of) if label is not None and (
        (proto is None and o.get(f) == PFX + a) or
        (o.get(f) == DIRECT and any((main(st, p) or SYSTEM) == a for p in of(ps))))]
    if proto not in (None, "awg"):
        return out
    for u in st.get("upstreams") or []:
        b = (u.get("bind") or m) if isinstance(u, dict) else None
        if b == a and isinstance(u, dict):
            out.append(Msg("ref.exit_bind", name=u.get("name") or ""))
    if (st.get("settings") or {}).get("own_src") == a:
        out.append(Msg("ref.own_src"))
    return out


# Частные сети (#70): внутренняя сеть провайдера между серверами, CGNAT облака, сеть Docker этой машины
PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


def private(ip) -> bool:
    """IPv4 из частной сети (PRIVATE_NETS)."""
    v = ipv4(ip)
    return bool(v) and any(ipaddress.IPv4Address(v) in n for n in PRIVATE_NETS)


def bind_of(st: dict, u: dict) -> str:
    """С какого адреса выход подключается к своему серверу: system или IPv4 (основной, если не задан)."""
    b = u.get("bind") or ""
    known = set(out_hosts(st))
    if b == SYSTEM or b in known:
        return b
    return main(st) or SYSTEM


# ------------------------------------------------------------------ окно исходящего адреса (1.25.0)
def _name(rule: dict):
    """Подпись правила: его название или первый список (браузер переводит имя списка сам)."""
    return rule.get("comment") or Msg("ra.list", list=(rule.get("lists") or ["?"])[0])


def places(st: dict) -> list[tuple[str, dict, str, Msg]]:
    """Места, где сейчас «Напрямую» (с любым адресом): (ключ места, объект, поле, подпись). Ключ — для окна
    исходящего адреса («Маршрутизация» → «Адреса сервера»): default | default@<протокол> | rule:<id>:<поле> | client:<ключ> | client_fb:<ключ> |
    crule:<ключ>:<id>:<поле> | exit:<id>:<поле> | tg."""
    out = []
    kinds = {"outbound": "", "balance_fb": "_fb", "quota_action": "_q"}

    def add(key, o, f, label):
        if is_direct(o.get(f)):
            out.append((key, o, f, label))
    r = st.get("routing") or {}
    # при балансировке «По умолчанию» — это выход, когда все выходы балансировки недоступны; у каждой записи — своя
    for p, rec in protos.routes(st):
        add("default" if p == "awg" else "default@" + p, rec, "default",
            of_default(st, p, Msg("ra.p_default_bal" if (rec.get("balance") or {}).get("on") else "ra.p_default")))
    for i, rule in enumerate(r.get("rules") or []):
        for f, sfx in kinds.items():
            if f == "outbound" and rule.get("balance"):
                continue
            add(f"rule:{rule.get('id')}:{f}", rule, f, Msg("ra.p_rule" + sfx, n=i + 1, name=_name(rule)))
    for pk, c in (st.get("clients") or {}).items():
        name = c.get("name") or str(pk)[:8]
        add(f"client:{pk}", c, "outbound", Msg("ra.p_client", client=name))
        add(f"client_fb:{pk}", c, "balance_fb", Msg("ra.p_client_fb", client=name))
        if c.get("rules_mode") == "custom":
            for i, rule in enumerate(c.get("rules") or []):
                for f, sfx in kinds.items():
                    if f == "outbound" and rule.get("balance"):
                        continue
                    add(f"crule:{pk}:{rule.get('id')}:{f}", rule, f,
                        Msg("ra.p_crule" + sfx, client=name, n=i + 1, name=_name(rule)))
    for u in st.get("upstreams") or []:
        add(f"exit:{u['id']}:fallback", u, "fallback", Msg("ra.p_exit_fb", name=u.get("name") or ""))
        add(f"exit:{u['id']}:quota_action", u, "quota_action", Msg("ra.p_exit_q", name=u.get("name") or ""))
    tg = (st.get("settings") or {}).get("telegram")
    if isinstance(tg, dict):
        add("tg", tg, "via", Msg("ra.p_tg"))
    return out


def place_protos(st: dict, key: str, proto_of=None) -> list[str]:
    """Чьих клиентов касается место key (places): своей записи «По умолчанию», правила «только для …», клиента (proto_of: ключ
    клиента → протокол); «Напрямую» там — основной адрес этих протоколов."""
    kind, _, rest = key.partition(":")
    if kind == "default":
        return protos.followers(st)
    if kind.startswith("default@"):
        return [kind[len("default@"):]]
    if kind == "rule":
        rule = next((x for x in (st.get("routing") or {}).get("rules") or () if str(x.get("id")) == rest.rpartition(":")[0]), {})
        return list(protos.rule_protos(rule))
    if kind in ("client", "client_fb", "crule") and proto_of is not None:
        who = rest if kind != "crule" else rest.rpartition(":")[0].rpartition(":")[0]
        return list(dict.fromkeys(proto_of(pk) or "awg" for pk in groups.members(st, who) or (who,)))
    return ["awg"] if kind == "tg" else list(protos.PROTOS)


def place_proto(st: dict, key: str, proto_of=None) -> str:
    """Один протокол места key — чьим основным адресом его подписать, когда там просто «Напрямую»: первый из включённых."""
    return in_play(st, place_protos(st, key, proto_of))[0]


def place_addrs(st: dict, key: str, v: str, proto_of=None) -> list[str]:
    """С каких адресов идёт место key с выходом v: просто «Напрямую» — с основного адреса каждого из своих включённых протоколов
    (обычно он у всех один), «Напрямую — адрес» — с него."""
    return list(dict.fromkeys(addr_of(st, v, p) for p in in_play(st, place_protos(st, key, proto_of))))


def addr_of(st: dict, v: str, proto: str = "awg") -> str:
    """Адрес места «Напрямую»: system или IPv4 (просто direct — основной протокола)."""
    return split(v)[1] or main(st, proto) or SYSTEM


# ------------------------------------------------------------------ ввод
_SPLIT = re.compile(r"[,\s]+")


class AddrError(ValueError):
    def __init__(self, msg: Msg):
        super().__init__(str(msg))
        self.msg = msg


def parse_out_hosts(value) -> list[str]:
    """Дополнительные исходящие адреса: только IPv4 (через запятую, пробел, перевод строки — или списком). Домен —
    ошибка: адрес добавляется в систему сервера, а домен туда не добавить."""
    if isinstance(value, str):
        items = _SPLIT.split(value)
    elif isinstance(value, list) and all(isinstance(x, str) for x in value):
        items = value
    else:
        raise AddrError(Msg("err.bad_value"))
    out = []
    for raw in items:
        h = raw.strip()
        if not h:
            continue
        a = ipv4(h)
        if a is None or not usable(a):
            raise AddrError(Msg("srv.bad_out_host", value=h[:60]))
        if a not in out:
            out.append(a)
    if len(out) > OUT_HOSTS_MAX:
        raise AddrError(Msg("srv.out_hosts_max", n=OUT_HOSTS_MAX))
    return out


def usable(a: str) -> bool:
    """Адрес, с которого можно выходить в интернет: не 0.0.0.0/8, не 127/8, не link-local, не групповой и не служебный."""
    ip = ipaddress.IPv4Address(a)
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved
                or int(ip) >> 24 == 0 or ip == ipaddress.IPv4Address("255.255.255.255"))
