"""Запись сервера DNS: свой DNS правила по доменам (1.25.0) и общие «Серверы DNS» (1.27.0, #96) — один разбор на оба места.
Обычный DNS — IPv4 («77.88.8.8»; у общих серверов — способом из «Шифрования запросов DNS»), DoH —
«https://имя[:порт]/путь» (HTTP/2 или HTTP/1.1 — что выберет сервер), DoH только по HTTP/3 — «h3://имя[:порт]/путь» (только у
правила: проверка пути общих серверов его не умеет), DoT — «tls://имя[:порт]» (имя или IPv4). Как вписан, так и спрашивается:
шифрованный, который не ответил, без шифрования не спрашивается, и на другой способ сам не переходит (владелец 2026-11-26).
Правилу — до двух записей (MAX), общих — до четырёх (SHARED_MAX): следующая спрашивается, когда не ответила предыдущая.
Адрес имени можно вписать самому — «#IPv4» в конце записи: «https://dns.example/dns-query#192.0.2.1».

Имя сервиса (dns.google) на пути «напрямую» с адреса системы разбирает панель в своей сети: dnsproxy.py работает в сети
сервера AWG, где имён не разобрать («nsenter -n меняет только сеть»), и получает запись с адресом:
«tls://dns.google#8.8.8.8» (for_proxy). На пути через выход и «Напрямую — адрес» имя ищет сам dnsproxy.py тем же путём
(dnsproxy._name_addr), чтобы запрос не ушёл мимо выхода или с адреса системы. Общие серверы идут в программу с адресом на любом
пути (Engine.dns_servers): искать его ей не у кого — она спросила бы их же.

На диске и в резервной копии (to_disk) в «dns» правила — только обычные адреса: панель до 1.25.0 других не понимает и
спрашивала бы «tls://…» как адрес (правило без ответа). Без них она спрашивает общие серверы. Весь список по порядку —
в «dns_all»; from_disk его возвращает, если обычные адреса за это время не правили (откат и правка в прежнем выпуске). Общие
серверы — так же: в «client_dns» только цифры, весь список — в «client_dns_all» (1.26.0 на «https://…» там отказывает во всей
копии; цифр нет — пусто, и она берёт свои 1.1.1.1 и 1.0.0.1). Вписанный руками адрес («#IPv4») 1.26.0 тоже не разбирает: в
«dns_all» — без него, записи с ним — в «dns_at»."""
from __future__ import annotations

import copy
import ipaddress
import re
import socket
import threading
import time

MAX = 2                         # записей своего DNS у правила
SHARED_MAX = 4                  # общих «Серверов DNS» (settings.client_dns)
DOT_PORT, DOH_PORT = 853, 443
DOH_PATH = "/dns-query"
LOOKUP_TIMEOUT = 3.0
ALL = "dns_all"                 # поле правила на диске: весь список, когда в нём есть шифрованные (без «#адрес»)
AT = "dns_at"                   # и он же с адресами, вписанными руками («#IPv4»), когда они есть
SHARED, SHARED_ALL = "client_dns", "client_dns_all"      # общие серверы (settings): на диске — цифры и весь список

_NAME = re.compile(r"^(?=.{1,253}\Z)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\Z")
_PATH = re.compile(r"^/[A-Za-z0-9/._~%+-]*\Z")


class DnsAddrError(ValueError):
    """Неверная запись: why — "bad" (не адрес DNS), "v6" (адрес IPv6), "many" (больше, чем можно), "h3" (здесь не спрашивается);
    value — что вписано."""

    def __init__(self, why: str, value: str = ""):
        super().__init__(why)
        self.why, self.value = why, value


def _ipv4(s: str) -> str | None:
    """IPv4 для DNS (не 0.0.0.0, не multicast); не IPv4 — None. IPv6 — ошибка: в туннеле и у DNS на сервере только IPv4."""
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if a.version != 4:
        raise DnsAddrError("v6", s)
    if a.is_unspecified or a.is_multicast:
        raise DnsAddrError("bad", s)
    return str(a)


def _host(s: str, raw: str) -> str:
    if s.startswith("[") or s.count(":"):
        raise DnsAddrError("v6", raw)
    ip = _ipv4(s)
    if ip:
        return ip
    try:
        name = s.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise DnsAddrError("bad", raw) from None
    if not _NAME.match(name) or name.replace(".", "").isdigit():
        raise DnsAddrError("bad", raw)
    return name


def parse(s) -> dict:
    """Одна запись → {"mode": plain|doh|doh3|dot, "host": IPv4 или имя, "port", "path", "ip": адрес имени, вписанный руками
    («#IPv4»), или None}. Неверная — DnsAddrError."""
    raw = str(s).strip() if isinstance(s, str) else ""
    if not raw or len(raw) > 200:
        raise DnsAddrError("bad", raw[:60])
    if "://" not in raw:
        ip = _ipv4(raw)
        if not ip:
            raise DnsAddrError("bad", raw[:60])
        return {"mode": "plain", "host": ip, "port": 53, "path": "", "ip": None}
    scheme, rest = raw.split("://", 1)
    rest, mark, at = rest.partition("#")
    ip = _ipv4(at) if mark else None
    if mark and not ip:
        raise DnsAddrError("bad", raw[:60])
    scheme = scheme.lower()
    if scheme == "tls":
        mode, port = "dot", DOT_PORT
        hostport, path = rest.rstrip("/"), ""
        if "/" in hostport:
            raise DnsAddrError("bad", raw[:60])
    elif scheme in ("https", "h3"):
        mode, port = ("doh" if scheme == "https" else "doh3"), DOH_PORT
        hostport, sl, path = rest.partition("/")
        path = sl + path
        path = re.sub(r"\{\?[^}]*\}$", "", path)        # шаблон из документации: …/dns-query{?dns}
        if path in ("", "/"):
            path = DOH_PATH
        if not _PATH.match(path):
            raise DnsAddrError("bad", raw[:60])
    else:
        raise DnsAddrError("bad", raw[:60])
    host = hostport
    if hostport.count(":") == 1:
        host, p = hostport.split(":")
        if not p.isdigit() or not 1 <= int(p) <= 65535:
            raise DnsAddrError("bad", raw[:60])
        port = int(p)
    name = _host(host, raw[:60])
    if ip and _ipv4_quiet(name):
        raise DnsAddrError("bad", raw[:60])             # адрес у адреса
    return {"mode": mode, "host": name, "port": port, "path": path, "ip": ip}


def fmt(p: dict) -> str:
    """Запись в обычном виде (как сохраняется): порт — только не обычный."""
    if p["mode"] == "plain":
        return p["host"]
    at = "#" + p["ip"] if p.get("ip") else ""
    if p["mode"] == "dot":
        return "tls://" + p["host"] + ("" if p["port"] == DOT_PORT else f":{p['port']}") + at
    scheme = "h3" if p["mode"] == "doh3" else "https"
    return scheme + "://" + p["host"] + ("" if p["port"] == DOH_PORT else f":{p['port']}") + p["path"] + at


def entries(v, limit: int = MAX, shared: bool = False) -> list[str]:
    """Поле (список или строка через запятую или пробел) → записи в обычном виде без повторов; пусто — []. shared — общие
    «Серверы DNS»: «h3://» там не спрашивается (проверка пути «напрямую», dnsproxy._check, его не умеет)."""
    if v in (None, "", []):
        return []
    if isinstance(v, list):
        items = [str(x) for x in v]
    elif isinstance(v, str):
        items = re.split(r"[,\s]+", v)
    else:
        raise DnsAddrError("bad", "")
    out = []
    for x in filter(None, (s.strip() for s in items)):
        p = parse(x)
        if shared and p["mode"] == "doh3":
            raise DnsAddrError("h3", x[:60])
        e = fmt(p)
        if e not in out:
            out.append(e)
    if len(out) > limit:
        raise DnsAddrError("many", str(limit))
    return out


def host(entry: str) -> str:
    try:
        return parse(entry)["host"]
    except DnsAddrError:
        return ""


def mode(entry: str) -> str | None:
    """Способ, вписанный в запись: "doh", "doh3" или "dot"; у цифр (у общих серверов — «Шифрование запросов DNS») — None."""
    try:
        m = parse(entry)["mode"]
    except DnsAddrError:
        return None
    return None if m == "plain" else m


def bare(entry: str) -> str:
    """Запись без адреса имени («#IPv4» — вписанного руками или найденного панелью)."""
    return entry.split("#", 1)[0]


def address(entry: str) -> str | None:
    """IPv4, по которому запись спрашивается: она сама, адрес в ней или после «#» (for_proxy, вписан руками); имя без адреса — None."""
    try:
        p = parse(entry)
    except DnsAddrError:
        return None
    return p["ip"] or (p["host"] if _ipv4_quiet(p["host"]) else None)


def is_h3(entry) -> bool:
    """Запись DoH только по HTTP/3 («h3://…»)."""
    return isinstance(entry, str) and entry.lower().startswith("h3://")


def is_plain(entry) -> bool:
    return isinstance(entry, str) and "://" not in entry


def names(entries_) -> list[str]:
    """Имена сервисов (не адреса) из записей: их адрес узнаёт панель (вписан руками — не нужно)."""
    out = []
    for e in entries_ or ():
        try:
            p = parse(e)
        except DnsAddrError:
            continue
        if p["mode"] != "plain" and not p["ip"] and not _ipv4_quiet(p["host"]) and p["host"] not in out:
            out.append(p["host"])
    return out


def _ipv4_quiet(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).version == 4
    except ValueError:
        return False


def _usable(ip: str) -> bool:
    """Адрес из ответа резолвера, на котором может быть сервис: «этот самый компьютер» и 0.0.0.0 отдают вместо запрещённых имён."""
    a = ipaddress.IPv4Address(ip)
    return not (a.is_unspecified or a.is_loopback or a.is_multicast)


def lookup(hosts, timeout: float = LOOKUP_TIMEOUT, keep: dict | None = None, late=None) -> dict[str, list[str]]:
    """IPv4 имён в сети панели, параллельно, всего не дольше timeout: {имя: [адрес, запасной]}; не разобранных нет. Адресов у
    большинства сервисов два и больше, и первый может не открываться именно отсюда — тогда программа DNS спросит второй (Ю2.02). keep —
    прежние адреса имён: те, что есть и в новом ответе, остаются на своих местах (сервис с меняющимся набором адресов не дёргал бы
    программу DNS раз в 10 минут). late(имя, адреса) — ответ пришёл после срока: имя найдётся следующим проходом."""
    res: dict[str, list[str]] = {}
    end = time.monotonic() + timeout          # общий срок на все имена, а не timeout на каждое по очереди (А10)

    def one(h):
        try:
            # наименьшие из адресов, а не первые: порядок в ответе меняется при каждом запросе, и запись для
            # dnsproxy.py менялась бы — SIGHUP и сброс кэша раз в 10–20 минут (П47)
            got = {a[4][0] for a in socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_STREAM) if _usable(a[4][0])}
            ips = [a for a in (keep or {}).get(h) or () if a in got]
            ips = (ips + sorted(got - set(ips), key=ipaddress.ip_address))[:2]
        except (OSError, UnicodeError, ValueError):
            return
        if ips and (late is None or time.monotonic() < end):
            res[h] = ips
        elif ips:
            late(h, ips)
    ths = [threading.Thread(target=one, args=(h,), daemon=True) for h in hosts]
    for th in ths:
        th.start()
    for th in ths:
        th.join(max(0.0, end - time.monotonic()))
    return dict(res)


def for_proxy(entry: str, ips: dict) -> str:
    """Запись для dnsproxy.py: у имени — адрес после «#» («tls://dns.google#8.8.8.8»), вписанный руками — как есть; адреса ещё
    нет — без него (dnsproxy.py такой сервер не спрашивает: не ответил)."""
    try:
        p = parse(entry)
    except DnsAddrError:
        return entry
    if p["mode"] == "plain" or p["ip"] or _ipv4_quiet(p["host"]) or not ips.get(p["host"]):
        return fmt(p)
    return fmt({**p, "ip": ips[p["host"]]})


# ---------------------------------------------------------------- диск и копии
def rules_of(st: dict):
    """Все правила состояния: общие и свои правила клиентов."""
    return _rules(st)


def _rules(st: dict):
    r = st.get("routing")
    if isinstance(r, dict):
        yield from (x for x in r.get("rules") or [] if isinstance(x, dict))
    for c in (st.get("clients") or {}).values():
        if isinstance(c, dict):
            yield from (x for x in c.get("rules") or [] if isinstance(x, dict))


def _enc(v) -> bool:
    return isinstance(v, list) and not all(map(is_plain, v))


def _has_enc(st: dict) -> bool:
    s = st.get("settings")
    return isinstance(s, dict) and (_enc(s.get(SHARED)) or SHARED_ALL in s) or \
        any(_enc(x.get("dns")) or ALL in x or AT in x for x in _rules(st))


def to_disk(st: dict) -> dict:
    """Состояние для state.json и копии: в «dns» правил и в общих серверах — только обычные адреса, весь список — рядом.
    Без шифрованных — то же состояние, без копии (так почти у всех, а запись идёт на каждое изменение)."""
    if not _has_enc(st):
        return st
    out = copy.deepcopy(st)
    for x in _rules(out):
        x.pop(ALL, None)
        x.pop(AT, None)
        d = x.get("dns")
        if _enc(d):
            x[ALL] = [bare(e) for e in d]
            if x[ALL] != d:
                x[AT] = d
            plain = [e for e in d if is_plain(e)]
            if plain:
                x["dns"] = plain
            else:
                x.pop("dns")
    s = out.get("settings")
    if isinstance(s, dict):
        s.pop(SHARED_ALL, None)
        d = s.get(SHARED)
        if _enc(d):
            s[SHARED_ALL] = d
            s[SHARED] = [e for e in d if is_plain(e)]       # пусто — 1.26.0 берёт 1.1.1.1 и 1.0.0.1
    return out


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии): «dns_all» → «dns», «client_dns_all» → «client_dns», если обычные адреса в них те же (иначе
    их правили в прежнем выпуске — его список и остаётся). «DNS на сервере» там выключили, а цифр среди общих серверов нет —
    записи с именем не возвращаются: прежний выпуск раздавал клиентам свои 1.1.1.1 и 1.0.0.1, они и показаны."""
    def same(whole, plain) -> bool:
        return isinstance(whole, list) and all(isinstance(e, str) for e in whole) and \
            [e for e in whole if is_plain(e)] == list(plain or [])
    for x in _rules(st):
        a, at = x.pop(ALL, None), x.pop(AT, None)
        if same(a, x.get("dns")):
            x["dns"] = at if same(at, x.get("dns")) and [bare(e) for e in at] == a else a
    s = st.get("settings")
    if isinstance(s, dict) and SHARED_ALL in s:
        a = s.pop(SHARED_ALL)
        d = s.get(SHARED)
        if same(a, d if isinstance(d, list) else []) and (s.get("panel_dns") or any(map(is_plain, a))):
            s[SHARED] = a
    return st


def on_disk(st: dict) -> bool:
    """Есть ли в состоянии с диска поля to_disk (from_disk нужен)."""
    s = st.get("settings")
    return isinstance(s, dict) and SHARED_ALL in s or any(ALL in x or AT in x for x in _rules(st))
