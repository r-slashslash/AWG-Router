"""Списки сетей: страны, URL-списки, ручные CIDR; списки доменов (domains.py)."""
from __future__ import annotations

import array
import bisect
import ipaddress
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit, urlunsplit

from . import config, domains, srcnet
from .i18n import Msg

COUNTRY_SOURCES = [
    # Фактическая регистрация сетей (включая субаллокации) — точнее для маршрутизации
    "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc}/{cc}-ipv4.txt",
    # Делегирование RIR
    "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/ipv4-aggregated.txt",
    "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone",
]

ASN_SOURCES = [
    # Префиксы, анонсируемые автономной системой (обновляется ежедневно)
    "https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn}/ipv4-aggregated.txt",
]
# Запасной источник — живые BGP-данные RIPE NCC
RIPESTAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"

# Коды стран для подсказки при вводе (названия переводит браузер)
COUNTRY_CODES = ["ru", "cn", "ir", "by", "kz", "ua", "uz", "am", "ge", "az", "kg", "tj", "tm",
                 "md", "tr", "ae", "us", "de", "nl", "fi", "fr", "gb", "pl", "lv", "lt", "ee",
                 "se", "jp", "kr", "sg", "hk", "in", "vn", "th", "id", "my", "il", "sa", "eg",
                 "br", "ca", "cy", "rs", "mn", "kp", "af", "iq", "pk", "tw", "mo"]


LISTS_DIR = os.path.join(config.DATA_DIR, "lists")
LINE_TOKEN = re.compile(r"^\s*([0-9.]+(?:/[0-9.]+)?)")       # и маской: «/255.255.255.0» до 1.27.0 читалось как /25


WIDE_MIN = 8        # в скачанных списках префиксы короче /8 не принимаются (испорченная строка, а не страна)


class Nets:
    """Набор сетей IPv4 как отрезки адресов [начало, конец] — числа в array, а не объекты IPv4Network.
    Большой список по ссылке (сотни тысяч строк) объектами занимал сотни мегабайт: на сервере с 1 ГБ памяти
    панель могло убить ядро. Отрезки уже слиты (пересечения и соседи), как после collapse_addresses; наружу —
    те же сети CIDR по порядку (итерация даёт IPv4Network по одной, cidrs() — строки)."""

    __slots__ = ("starts", "ends", "_n")

    def __init__(self, packed=()):
        # packed — числа (начало << 32) | конец; сортировка по началу, потом слияние
        self.starts, self.ends = array.array("I"), array.array("I")
        cur_s = cur_e = -1
        for v in sorted(packed):
            a, b = v >> 32, v & 0xFFFFFFFF
            if cur_e >= 0 and a <= cur_e + 1:
                if b > cur_e:
                    cur_e = b
                continue
            if cur_e >= 0:
                self.starts.append(cur_s)
                self.ends.append(cur_e)
            cur_s, cur_e = a, b
        if cur_e >= 0:
            self.starts.append(cur_s)
            self.ends.append(cur_e)
        self._n = sum(1 for _ in self._blocks())

    def _blocks(self):
        """(адрес сети, длина префикса) по порядку: каждый отрезок — наименьшим числом сетей CIDR."""
        for a, b in zip(self.starts, self.ends):
            while a <= b:
                size = (a & -a) if a else 1 << 32
                while size > b - a + 1:
                    size >>= 1
                yield a, 33 - size.bit_length()
                a += size

    def cidrs(self):
        for a, plen in self._blocks():
            yield f"{a >> 24}.{(a >> 16) & 255}.{(a >> 8) & 255}.{a & 255}/{plen}"

    def __iter__(self):
        for a, plen in self._blocks():
            yield ipaddress.IPv4Network((a, plen))

    def __len__(self) -> int:
        return self._n

    def __bool__(self) -> bool:
        return self._n > 0

    @property
    def addresses(self) -> int:
        return sum(b - a + 1 for a, b in zip(self.starts, self.ends))


def _lines(text: str):
    """Строки без списка всех строк (splitlines на 60 МБ текста — ещё сотня мегабайт)."""
    for m in re.finditer(r"[^\r\n]+", text):
        yield m.group(0)


def _packed(text: str, min_prefix: int, out: array.array) -> None:
    for line in _lines(text):
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or ":" in line.split()[0]:
            continue
        # допускаем "a.b.c.d/nn", "a.b.c.d", а также запятые/пробелы
        for tok in re.split(r"[,\s]+", line):
            m = LINE_TOKEN.match(tok)
            if not m:
                continue
            try:
                n = ipaddress.IPv4Network(m.group(1), strict=False)
            except ValueError:
                continue
            if n.prefixlen >= min_prefix:
                a = int(n.network_address)
                out.append((a << 32) | (a + n.num_addresses - 1))


def parse_nets(*texts: str, min_prefix: int = 0) -> Nets:
    """Сети из текстов (несколько ссылок одного списка — вместе) → Nets."""
    packed = array.array("Q")
    for text in texts:
        _packed(text, min_prefix, packed)
    return Nets(packed)


def parse_cidrs(text: str, min_prefix: int = 0) -> Nets:
    """min_prefix — для скачанных списков (страны, ASN, по ссылке): сеть шире /8 там означает испорченную
    строку, и правило «список → напрямую» увело бы мимо выхода огромную часть интернета. Ручной список
    не ограничивается: там это решение человека."""
    return parse_nets(text, min_prefix=min_prefix)


def merge(parts) -> Nets:
    """Несколько наборов сетей (ASN списка) — в один."""
    packed = array.array("Q")
    for n in parts:
        if isinstance(n, Nets):
            packed.extend((a << 32) | b for a, b in zip(n.starts, n.ends))
        else:
            for x in n:
                a = int(x.network_address)
                packed.append((a << 32) | (a + x.num_addresses - 1))
    return Nets(packed)


def count_ipv6(text: str) -> int:
    """Сколько IPv6-адресов и подсетей в тексте: parse_cidrs их пропускает (в туннеле только
    IPv4), а пользователю стоит знать, что часть его списка не используется."""
    n = 0
    for line in _lines(text):
        line = line.split("#", 1)[0].split(";", 1)[0]
        for tok in re.split(r"[,\s]+", line):
            if ":" not in tok:
                continue
            try:
                ipaddress.IPv6Network(tok.strip("[]"), strict=False)
                n += 1
            except ValueError:
                continue
    return n


def _is_net(tok: str) -> bool:
    """Адрес или подсеть целиком: у «1.2.3.4-1.2.3.9» разбор берёт только начало."""
    try:
        ipaddress.ip_network(tok.strip("[]"), strict=False)
    except ValueError:
        return False
    return ":" in tok or LINE_TOKEN.fullmatch(tok) is not None


def unread(text: str) -> tuple[int, str]:
    """Адреса, вписанные руками: сколько строк не разобрано целиком и первая из них (об IPv6 говорит count_ipv6). После «;» —
    комментарий; стоит там адрес — человек думал, что это разделитель."""
    n, first = 0, ""
    for line in _lines(text):
        head, _, note = line.split("#", 1)[0].partition(";")
        if not all(map(_is_net, filter(None, re.split(r"[,\s]+", head)))) or any(map(_is_net, note.split()[:1])):
            n += 1
            first = first or line.strip()[:domains.UNREAD_LINE]
    return n, first


def path_for(list_id: str) -> str:
    return os.path.join(LISTS_DIR, f"{list_id}.txt")


def save_cidrs(list_id: str, nets) -> None:
    lines = nets.cidrs() if isinstance(nets, Nets) else (str(n) for n in nets)
    domains.write_atomic(path_for(list_id), "".join(x + "\n" for x in lines))


def load_cidrs(list_id: str) -> list[str]:
    try:
        with open(path_for(list_id)) as f:
            return [l.strip() for l in f if l.strip()]
    except FileNotFoundError:
        return []


def delete_cidrs(list_id: str) -> None:
    try:
        os.remove(path_for(list_id))
    except FileNotFoundError:
        pass
    domains.delete(list_id)


def fetch_domains(lst: dict) -> tuple[list[str], list[str]]:
    """Список доменов: строки текста + содержимое ссылок из него → (домены, ошибки ссылок, что не скачались).
    Бросает ListError, когда доменов нет совсем."""
    urls, text = domains.split_source(lst.get("source", ""))
    found = domains.parse(text)
    errors = []
    lost = 0
    for url in urls:
        try:
            got, missed = _site_file(url)
            if not got:
                # пустой ответ 200 — тоже сбой: иначе домены этой ссылки молча пропадали до следующего обновления
                raise RuntimeError("empty")
            found += got
            errors += missed
        except TooLarge:
            # больше MAX_DOMAINS имён наверняка — отказ сразу, без разбора: десятки мегабайт текста на сервере с 1–2 ГБ
            # убивали панель, и после перезапуска — снова, по кругу (Л10.08)
            raise ListError(Msg("list.too_many_domains", n=domains.MAX_DOMAINS)) from None
        except Exception as e:  # noqa: BLE001
            lost += 1
            errors.append(f"{url.split('/')[2]}: {e}")
    if errors and (not found or lost == len(urls) and not text.strip()):
        raise ListError(Msg("list.fetch_failed", detail="; ".join(errors)))
    names = domains.compact(list(dict.fromkeys(found)))
    if not names:
        raise ListError(Msg("list.no_domains"))
    if len(names) > domains.MAX_DOMAINS:
        raise ListError(Msg("list.too_many_domains", n=domains.MAX_DOMAINS))
    return names, errors


INCLUDE_MAX = 400           # файлов, на которые список ссылается: у самых больших списков v2fly — до 362
INCLUDE_POOL = 4            # сколько из них скачивать разом: через далёкий выход каждый — секунда-две
RETRY = (2, 5)              # паузы перед повтором, с: на частые запросы GitHub изредка отвечает 503 (стенд этапа 5.1), и повтор проходит


def _http(e: Exception) -> int | None:
    """Код ответа сайта, если он ответил: у urllib — e.code, через выход — словами «HTTP 404»."""
    if isinstance(code := getattr(e, "code", None), int):
        return code
    m = re.findall(r"\bHTTP (\d{3})\b", str(e))
    return int(m[-1]) if m else None


def _shut(e: Exception) -> None:
    """Ответ с ошибкой держит соединение открытым, пока его не закроют."""
    if isinstance(e, urllib.error.HTTPError):
        e.close()


def _fetch_site(url: str, end: float) -> str:
    """Файл списка доменов; сайт занят (429, 5xx) — ещё раз, если до end есть время."""
    for pause in (*RETRY, None):
        try:
            return _fetch(url, limit=DOMAINS_FETCH_MAX)
        except TooLarge:
            raise
        except Exception as e:  # noqa: BLE001
            if pause is None or _http(e) not in (429, 500, 502, 503, 504) or time.monotonic() + pause > end:
                raise
            _shut(e)
        time.sleep(pause)
    raise AssertionError


def _beside(url: str, name: str) -> str:
    """Ссылка на файл name рядом с файлом url: та же папка того же сайта («?raw=true» — как у него)."""
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, u.path.rsplit("/", 1)[0] + "/" + quote(name, safe="!"), u.query, ""))


def _site_file(url: str) -> tuple[list[str], list[str]]:
    """Список доменов по ссылке вместе с файлами рядом, на которые он ссылается («include:ipip»; так устроены списки v2fly): до 1.27.0
    такие строки пропадали, и сайты этих файлов молча шли не по правилу. → (домены, что из файлов рядом не скачалось)."""
    end = time.monotonic() + FETCH_DEADLINE
    texts = {url: _fetch_site(url, end)}
    size, out, errors, seen = len(texts[url]), [], [], set()

    def load(u: str) -> str | Exception:
        nonlocal size
        try:
            if size > DOMAINS_FETCH_MAX:
                raise TooLarge(f"larger than {DOMAINS_FETCH_MAX // 2**20} MB")
            if time.monotonic() > end:
                raise RuntimeError(f"too slow: more than {FETCH_DEADLINE} s")
            text = _fetch_site(u, end)
            size += len(text)
            return text
        except Exception as e:  # noqa: BLE001
            _shut(e)
            return e
    todo = [(url, frozenset(), frozenset())]
    with ThreadPoolExecutor(INCLUDE_POOL) as pool:
        while todo := [x for x in dict.fromkeys(todo) if x not in seen]:
            seen.update(todo)
            new = [u for u in dict.fromkeys(x[0] for x in todo) if u not in texts]
            if len(new) > (room := INCLUDE_MAX + 1 - len(texts)):
                errors.append(f"more than {INCLUDE_MAX} files")
                new = new[:room]
            for u, got in zip(new, pool.map(load, new)):
                texts[u] = got if isinstance(got, str) else ""
                if isinstance(got, TooLarge):
                    raise got
                # такого файла рядом нет (копия одного файла, чужой формат) — как до 1.27.0, без него: ошибка держала бы список прежним
                if isinstance(got, Exception) and _http(got) not in (404, 410):
                    errors.append(str(got) if "too slow" in str(got) else f"{u.split('?')[0].rsplit('/', 1)[-1]}: {got}")
            if size > DOMAINS_FETCH_MAX:
                raise TooLarge(f"larger than {DOMAINS_FETCH_MAX // 2**20} MB")
            step, todo = todo, []
            for u, need, no in step:
                out += domains.parse(texts.get(u, ""), need, no)
                # отбор складывается: «include:a @cn» — и для файлов, на которые ссылается сам a
                todo += [(_beside(u, name), need | a, no | b) for name, a, b in domains.includes(texts.get(u, ""))]
    return out, [f"{url.split('/')[2]}: {e}" for e in dict.fromkeys(errors)]


FETCH_MAX = 64 * 1024 * 1024
# список доменов по ссылке: 300 000 имён (MAX_DOMAINS) — ~6–7 МБ, больше 16 МБ — заведомо больше; скачивание обрывается
DOMAINS_FETCH_MAX = 16 * 1024 * 1024


class TooLarge(RuntimeError):
    """Ответ больше предела (скачивание оборвано на нём)."""
FETCH_DEADLINE = 300        # секунд на всё скачивание: timeout у urlopen — на одно чтение, и сервер, что шлёт по
                            # байту раз в 29 секунд, держал бы обновление всех списков до перезапуска панели
# Скачать через рабочий выход (url → (текст, framed)), если напрямую не вышло: задаёт app/panel.py. Нужно серверам в КНР и
# Иране, где raw.githubusercontent.com часто закрыт, — иначе списки стран пусты и их правила не действуют.
alt_fetch = None


def whole_lines(text: str, framed: bool) -> str:
    """Ответ без Content-Length и без chunked заканчивается, когда сервер закрыл соединение, — и обрыв
    выглядит так же. Недописанная последняя строка «185.10.0.0/16» превратилась бы в «185.10.0.0/1»
    (половина интернета), поэтому у такого ответа она отбрасывается."""
    if framed or not text or text.endswith("\n"):
        return text
    return text[:text.rfind("\n") + 1]


def _fetch_direct(url: str, timeout: int = 30, limit: int | None = None) -> tuple[str, bool]:
    """→ (текст, framed — у ответа есть Content-Length или chunked). limit — байт, по умолчанию FETCH_MAX."""
    limit = FETCH_MAX if limit is None else limit
    req = urllib.request.Request(url, headers={"User-Agent": "awg-router/1.0"})
    with srcnet.urlopen(req, timeout) as r:            # с адреса, с которого выходит сам сервер (1.25.0)
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status}")
        cl = (r.headers.get("Content-Length") or "").strip()
        if cl.isascii() and cl.isdigit() and int(cl) > limit:
            raise TooLarge(f"larger than {limit // 2**20} MB")          # и качать незачем
        data = _read_limited(r, limit + 1, time.monotonic() + FETCH_DEADLINE)
        if len(data) > limit:                      # раньше молча обрезалось на середине строки
            raise TooLarge(f"larger than {limit // 2**20} MB")
        cl = (r.headers.get("Content-Length") or "").strip()
        if cl.isascii() and cl.isdigit() and len(data) < int(cl):
            # read(n) при обрыве отдаёт, что успело прийти, без ошибки: обрезанный список заменил бы целый
            raise RuntimeError(f"cut short: {len(data)} of {cl} bytes")
        framed = bool(cl or r.headers.get("Transfer-Encoding"))
        return data.decode("utf-8", errors="replace"), framed


def _read_limited(r, limit: int, deadline: float) -> bytes:
    """Тело ответа: не больше limit байт и не дольше deadline (time.monotonic) — по одному чтению из сети."""
    buf = bytearray()
    while len(buf) < limit:
        if time.monotonic() > deadline:
            raise RuntimeError(f"too slow: {len(buf)} bytes in {FETCH_DEADLINE} s")
        chunk = r.read1(min(65536, limit - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def _fetch(url: str, timeout: int = 30, lines: bool = True, limit: int | None = None) -> str:
    """lines — ответ построчный (списки): недописанная последняя строка отбрасывается (whole_lines).
    JSON (RIPEstat) — без этого: обрыв в нём и так ошибка разбора. limit — байт ответа, больше — TooLarge."""
    text, framed = _fetch_any(url, timeout, limit)
    return whole_lines(text, framed) if lines else text


ALT_FOR = 600       # секунд: сайт напрямую не открылся, а через выход — да: остальное с него сразу через выход. Список v2fly — это и сотня
                    # файлов, и там, где GitHub закрыт, каждый ждал бы напрямую по полминуты
_alt_sites: dict[str, tuple[float, str]] = {}       # сайт → (до когда, почему не открылся напрямую)


def _fetch_any(url: str, timeout: int, limit: int | None = None) -> tuple[str, bool]:
    limit = FETCH_MAX if limit is None else limit
    site, alt = url.split("/")[2], alt_fetch is not None and url.startswith("https://")
    until, why = _alt_sites.get(site, (0.0, ""))
    if not alt or time.monotonic() >= until:
        try:
            return _fetch_direct(url, timeout, limit)
        except urllib.error.HTTPError:
            raise                                       # сайт ответил (404 и т. п.): через выход ответ тот же
        except TooLarge:
            raise                                       # через выход он не меньше
        except OSError as e:                            # не дошли: нет связи, сброс, подмена сертификата
            if not alt:
                raise
            why = str(e)
    try:
        text, framed = alt_fetch(url, limit)
    except Exception as e2:  # noqa: BLE001
        if "larger than" in str(e2):
            raise TooLarge(str(e2)) from None
        if _http(e2) is None:                           # не дошёл и выход: в следующий раз — снова напрямую
            _alt_sites.pop(site, None)
        raise RuntimeError(f"{why}; via exit: {e2}") from None
    _alt_sites[site] = (time.monotonic() + ALT_FOR, why)
    if len(text) > limit:
        raise TooLarge(f"larger than {limit // 2**20} MB")
    return text, framed


def fetch_list(lst: dict, stats: dict | None = None) -> Nets:
    """Скачивает/собирает список. Бросает исключение при неудаче.
    stats["v6"] — сколько IPv6-строк пропущено (для ручных списков и списков по ссылке)."""
    stats = stats if stats is not None else {}
    kind = lst["kind"]
    if kind == "manual":
        stats["v6"] = count_ipv6(lst.get("source", ""))
        return parse_cidrs(lst.get("source", ""))
    if kind == "country":
        cc = lst["source"].lower()
        errors = []
        for tpl in COUNTRY_SOURCES:
            url = tpl.format(cc=cc)
            try:
                nets = parse_cidrs(_fetch(url), WIDE_MIN)
                if nets:
                    return nets
                errors.append(f"{url.split('/')[2]}: empty")
            except Exception as e:  # noqa: BLE001
                errors.append(f"{url.split('/')[2]}: {e}")
        raise ListError(Msg("list.fetch_failed", detail="; ".join(errors)))
    if kind == "asn":
        nets = merge(_fetch_asn(asn) for asn in parse_asns(lst["source"]))
        if not nets:
            raise ListError(Msg("list.empty"))
        return nets
    if kind == "url":
        packed = array.array("Q")
        stats["v6"] = 0
        for url in domains.links(lst["source"]):
            text = _fetch(url)
            stats["v6"] += count_ipv6(text)
            _packed(text, WIDE_MIN, packed)
            del text
        nets = Nets(packed)
        del packed
        if not nets:
            raise ListError(Msg("list.empty"))
        return nets
    raise ListError(Msg("list.bad_kind", kind=kind))


def parse_asns(text: str) -> list[int]:
    """«AS13238, 15169 as47541» → [13238, 15169, 47541]"""
    out = []
    for tok in re.split(r"[,\s;]+", text or ""):
        m = re.fullmatch(r"(?i)(?:as)?(\d{1,10})", tok.strip())
        if m and 0 < int(m.group(1)) < 2 ** 32:
            out.append(int(m.group(1)))
    return list(dict.fromkeys(out))


def _fetch_asn(asn: int) -> Nets:
    errors = []
    for tpl in ASN_SOURCES:
        try:
            nets = parse_cidrs(_fetch(tpl.format(asn=asn)), WIDE_MIN)
            if nets:
                return nets
            errors.append("ipverse: empty")
        except Exception as e:  # noqa: BLE001
            errors.append(f"ipverse: {e}")
    try:
        import json
        data = json.loads(_fetch(RIPESTAT_URL.format(asn=asn), lines=False))
        nets = parse_cidrs("\n".join(p["prefix"] for p in data["data"]["prefixes"]), WIDE_MIN)
        if nets:
            return nets
        errors.append("ripestat: empty")
    except Exception as e:  # noqa: BLE001
        errors.append(f"ripestat: {e}")
    raise ListError(Msg("list.asn_failed", asn=asn, detail="; ".join(errors)))


class ListError(Exception):
    def __init__(self, msg: Msg):
        self.msg = msg
        super().__init__(str(msg))


_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def refresh(lst: dict) -> dict:
    """Обновляет файл списка; возвращает поля для записи в состояние. Один список обновляется одним
    потоком за раз: второй ждёт первого (фон, восстановление копии и кнопка «Обновить» могут совпасть)."""
    with _locks_guard:
        lock = _locks.setdefault(str(lst.get("id")), threading.Lock())
    with lock:
        return _refresh(lst)


def _refresh(lst: dict) -> dict:
    if lst["kind"] == "domains":
        try:
            names, errors = fetch_domains(lst)
        except ListError as e:
            return {"error": e.msg.to_json(), "checked": time.time()}
        except Exception as e:  # noqa: BLE001
            return {"error": Msg("list.fetch_failed", detail=str(e)[:300]).to_json(),
                    "checked": time.time()}
        err = Msg("list.fetch_failed", detail="; ".join(errors)[:300]).to_json() if errors else None
        if err and os.path.exists(domains.path_for(lst["id"])):
            # одна из ссылок не скачалась: без неё её домены пропали бы до следующего обновления (сутки), и
            # их сайты пошли бы мимо выхода — прежний список остаётся целиком, ошибка видна, попытка через 15 минут
            return {"error": err, "checked": time.time()}
        domains.save(lst["id"], names)
        n, line = domains.unread(domains.split_source(lst.get("source", ""))[1])
        # first — первый домен списка: им подписано правило со своим списком выхода («youtube.com +19»)
        return {"error": err, "count": len(names), "first": names[0][:80], "addresses": None, "skipped_v6": 0, "unread": n, "unread_line": line,
                "updated": time.time(), "checked": time.time()}
    stats: dict = {}
    try:
        nets = fetch_list(lst, stats)
    except ListError as e:
        return {"error": e.msg.to_json(), "checked": time.time()}
    except Exception as e:  # noqa: BLE001
        return {"error": Msg("list.fetch_failed", detail=str(e)[:300]).to_json(),
                "checked": time.time()}
    save_cidrs(lst["id"], nets)
    total = nets.addresses if isinstance(nets, Nets) else sum(n.num_addresses for n in nets)
    n, line = unread(lst.get("source", "")) if lst["kind"] == "manual" else (0, "")
    return {"error": None, "count": len(nets), "addresses": total, "skipped_v6": stats.get("v6", 0), "unread": n, "unread_line": line,
            "updated": time.time(), "checked": time.time()}


class Matcher:
    """Быстрая проверка вхождения IP в набор списков (для «проверки маршрута»)."""

    def __init__(self):
        self._cache: dict[str, tuple[float, array.array, array.array]] = {}

    def _load(self, list_id: str):
        # Л8.08: числа — в array (4 байта, а не ~36 у int в списке), записи удалённых списков забываются: миллион сетей
        # держал +62 МБ до перезапуска панели, даже когда список уже удалили
        # с 1.27.0 его зовёт и проход (путь DNS клиента с «Блокировать», #65), а не только «Проверка маршрута»: pop, а не
        # del — список могут забыть два потока сразу
        for gone in [k for k in list(self._cache) if not os.path.exists(path_for(k))]:
            self._cache.pop(gone, None)
        p = path_for(list_id)
        try:
            mtime = os.path.getmtime(p)
        except OSError:
            return array.array("I"), array.array("I")
        c = self._cache.get(list_id)
        if c and c[0] == mtime:
            return c[1], c[2]
        starts, ends = array.array("I"), array.array("I")
        for s in load_cidrs(list_id):
            n = ipaddress.IPv4Network(s)
            starts.append(int(n.network_address))
            ends.append(int(n.broadcast_address))
        self._cache[list_id] = (mtime, starts, ends)
        return starts, ends

    def contains(self, list_id: str, ip: str) -> str | None:
        starts, ends = self._load(list_id)
        x = int(ipaddress.IPv4Address(ip))
        i = bisect.bisect_right(starts, x) - 1
        if i >= 0 and x <= ends[i]:
            n = ipaddress.summarize_address_range(ipaddress.IPv4Address(starts[i]),
                                                  ipaddress.IPv4Address(ends[i]))
            return str(next(iter(n)))
        return None
