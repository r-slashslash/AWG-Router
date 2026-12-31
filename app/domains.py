"""Списки доменов: разбор распространённых форматов и проверка «домен или его поддомен».

Правило по домену действует на TCP 80/443: sniproxy.py узнаёт сайт по имени в начале
соединения (SNI у HTTPS, Host у HTTP) и ведёт его на выход правила (SOCKS5 — по имени).
Запись `example.com` подходит для `example.com` и всех `*.example.com`.
"""
from __future__ import annotations

import os
import re
import tempfile

from . import config

LISTS_DIR = os.path.join(config.DATA_DIR, "lists")
MAX_DOMAINS = 300_000
UNREAD_LINE = 60          # знаков неразобранной строки, которые показывает панель

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
# dnsmasq: server=/a.com/b.com/1.1.1.1, nftset=/a.com/…, ipset=/a.com/…, address=/a.com/…
_DNSMASQ = re.compile(r"^(?:server|nftset|ipset|address|local)=/([^#]*?)/[^/]*\Z")
_HOSTS_IP = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)\Z", re.I)


def normalize(name: str) -> str | None:
    """Домен в каноническом виде (строчные, без точки в конце, IDN → punycode) или None."""
    s = name.strip().strip(".").lower()
    if s.startswith("*."):
        s = s[2:]
    if not s or len(s) > 253:
        return None
    if any(ord(ch) > 127 for ch in s):
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = s.split(".")
    if not all(_LABEL.match(x) for x in labels):
        return None
    if labels[-1].isdigit():            # IP-адрес — не домен
        return None
    return s


_INCLUDE = re.compile(r"[A-Za-z0-9!._-]+")        # имя файла рядом: ни «/», ни другого сайта


# запятые и точки с запятой персидской и китайской раскладок: «netflix.com، hulu.com» читалось как сайт netflix.xn--com-nwe, и Netflix
# молча шёл не по правилу (Ю3.06)
COMMAS = str.maketrans("،、，؛；", ",,,;;")


def _bare(line: str) -> str:
    """Строка без комментария; строка-комментарий — пусто."""
    s = line.strip()
    # «[» — раздел из файла фильтров («[Adblock Plus 2.0]»); «['netflix.com', …]» — список из программы: сказать, что не прочитано
    if not s or s[0] in "#!;[" and not s.startswith(("['", '["')) or s.startswith("//"):
        return ""
    return re.split(r"\s#|\s//", s, maxsplit=1)[0].strip().translate(COMMAS)


# пометки списков v2fly после домена: «ip.cn @cn», «full:a.example @ads @!cn» (и «&список»). До 1.27.0 такая строка пропадала вся
_TAGS = re.compile(r"(?:\s+[@&][!\w-]+)+\Z")


def _untag(s: str) -> tuple[str, list[str]]:
    """Строка без пометок в конце и сами пометки («@cn» → «cn»)."""
    m = _TAGS.search(s) if "@" in s or "&" in s else None
    return (s[:m.start()], [x[1:] for x in m.group().split() if x[0] == "@"]) if m else (s, [])


def links(text: str) -> list[str]:
    """Ссылки через пробел, запятую, «;» или по одной в строке. Запятая и «;» бывают и в самой ссылке: делит только та, за
    которой начинается следующая."""
    return [x for tok in text.split() for x in re.split(r"[,;]+(?=https?://)", tok.rstrip(",;")) if x]


def several(line: str) -> list[str]:
    """Строка, где через запятую, пробел или «;» стоят одни домены и ссылки, → эти записи; любая другая — []. До 1.27.0
    «netflix.com, hulu.com» пропадала молча, и сайты шли не по правилу. Домен здесь — с точкой (зона — «.ru»): слово без неё («мои
    сайты», «GEOSITE,cn») — не запись. Разбор кончается на первой непонятной: скачанный файл бывает одной строкой в мегабайты."""
    out = []
    for m in re.finditer(r"\S+", _bare(line)):
        tok = m.group()
        for x in links(tok) if is_url(tok) else (p.group() for p in re.finditer(r"[^,;]+", tok)):
            if not is_url(x) and not ("." in x and normalize(x)):
                return []
            out.append(x)
    return out if len(out) > 1 else []


def _site(tok: str) -> str:
    """https://example.com/path → example.com; домен — как есть."""
    return tok.split("://", 1)[1].split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0] if "://" in tok else tok


def _candidates(line: str, whole: bool = False) -> list[str]:
    """Строка любого из поддерживаемых форматов → кандидаты в домены. whole — [] и тогда, когда часть строки пришлось бы отбросить."""
    s, tags = _untag(_bare(line))
    if not s:
        return []
    m = _DNSMASQ.match(s)
    if m:
        return [d for d in m.group(1).split("/") if d]
    if s.startswith("||"):                                  # Adblock: ||example.com^
        s = s[2:].split("^", 1)[0].split("$", 1)[0]
        return [s] if "/" not in s and "*" not in s else []
    low = s.lower()
    for p in ("domain:", "full:", "domain-suffix,", "domain,", "host-suffix,", "host,", "+."):
        if low.startswith(p):                               # v2ray / Clash / Surge
            if whole and p in ("domain:", "full:") and re.search(r"[,;\s]", s):
                return []                                   # «domain:a, domain:b»: прочитан был бы только первый
            return [s[len(p):].split(",", 1)[0].split(":@", 1)[0]]
    if low.startswith(("regexp:", "keyword:", "include:", "domain-keyword,", "ip-cidr", "geoip")):
        return []
    parts = s.split()
    if len(parts) >= 2 and _HOSTS_IP.match(parts[0]):        # hosts: 0.0.0.0 example.com
        return parts[1:]
    if (len(parts) > 1 or "," in s or ";" in s) and (many := several(s)):
        return [_site(x) for x in many]
    if len(parts) == 1:
        tok, _, tail = _site(parts[0].strip(",;")).partition(",")
        # «пишите @kanal» — не зона «пишите»: у домена с пометкой есть точка
        return [] if whole and tail or tags and "." not in tok else [tok]
    return []


def includes(text: str) -> list[tuple[str, frozenset, frozenset]]:
    """Файлы, на которые список v2fly ссылается строкой «include:имя»: [(имя, нужные пометки, ненужные)]. «include:x @cn» — из x
    только строки с @cn, «@-cn» — только без неё."""
    out = []
    for line in text.splitlines():
        if line.lstrip()[:8].lower() == "include:":
            s, tags = _untag(_bare(line))
            if _INCLUDE.fullmatch(name := s[8:].strip()):
                out.append((name, frozenset(x for x in tags if x[0] != "-"), frozenset(x[1:] for x in tags if x[0] == "-")))
    return out


def parse(text: str, need=frozenset(), no=frozenset()) -> list[str]:
    """Текст списка → домены без повторов, в исходном порядке. Поддомены уже вошедших
    доменов отбрасываются: `example.com` их и так покрывает. need, no — только строки с этими пометками и без тех (includes)."""
    seen: dict[str, None] = {}
    for line in text.splitlines():
        if (need or no) and not (need <= (tags := set(_untag(_bare(line))[1])) and not no & tags):
            continue
        for c in _candidates(line):
            d = normalize(c)
            if d:
                seen[d] = None
    return compact(list(seen))


def unread(text: str) -> tuple[int, str]:
    """Текст, вписанный руками: сколько строк не разобрано целиком и первая из них. Их сайты идут не по правилу — человеку это говорят
    (1.27.0). О скачанных списках не говорят: в них чужие форматы, и таких строк бывают тысячи."""
    n, first = 0, ""
    for line in text.splitlines():
        if _bare(line) and not ((got := _candidates(line, whole=True)) and all(normalize(x) for x in got)):
            n += 1
            first = first or line.strip()[:UNREAD_LINE]
    return n, first


def compact(names: list[str]) -> list[str]:
    have = set(names)
    out = []
    for d in names:
        labels = d.split(".")
        if any(".".join(labels[i:]) in have for i in range(1, len(labels))):
            continue
        out.append(d)
    return out


def is_url(line: str) -> bool:
    return bool(re.match(r"^https?://\S+\Z", line.strip()))


def split_source(text: str) -> tuple[list[str], str]:
    """Источник списка доменов: ссылки (их содержимое скачивается) и остальной текст."""
    urls, rest = [], []
    for line in text.splitlines():
        for x in several(line) or (links(line) if is_url(line) else [line]):
            (urls if is_url(x) else rest).append(x)
    return urls, "\n".join(rest)


def _typed(x: str) -> str:
    """Прототип чата М: «https://www.netflix.com/» и «www.netflix.com» → «netflix.com»."""
    m = re.fullmatch(r"https?://([^/?#:@]+)/?", x, re.I)
    host = m.group(1) if m else x
    return host[4:] if host.lower().startswith("www.") and host.count(".") >= 2 else host


def one_per_line(text: str) -> str:
    """Тем же текстом, но записи, что стояли через запятую, — по одной в строке (заметка в конце — строкой выше). Так он и хранится: 1.26.0
    такой строки не понимает, и список из одной неё стоил бы там отказа во всей копии."""
    out = []
    for line in text.splitlines():
        got = several(line) or (links(line) if is_url(line) else [])
        if not got and (bare := _untag(_bare(line)))[1] and _candidates(line, whole=True):
            got = [bare[0]]             # пометок «@cn» 1.26.0 тоже не понимает
        if got and (note := re.search(r"\s(?:#|//).*", line)):
            out.append(note.group().strip())
        # «netflix.com،»: сайт один, а знак 1.26.0 тоже не понимает; в заметке он — её текст
        got = [_typed(x) for x in got]
        if not got and _typed(line.strip()) != line.strip():
            got = [_typed(line.strip())]
        out += got or [line.translate(COMMAS) if not re.search(r"^\s*[#!;\[]|#|//", line) else line]
    return "\n".join(out)


def matches(name: str, domains: set[str]) -> str | None:
    """Запись списка, которой соответствует имя (оно само или его родитель), или None."""
    if len(name) > 254:
        return None
    labels = name.strip(".").lower().split(".")
    for i in range(len(labels)):
        d = ".".join(labels[i:])
        if d in domains:
            return d
    return None


# ------------------------------------------------------------------ файлы
def path_for(list_id: str) -> str:
    return os.path.join(LISTS_DIR, f"{list_id}.domains")


def write_atomic(path: str, text: str) -> None:
    """Файл списка целиком или никак: временный файл со своим именем (два обновления одного списка
    одновременно — фон, восстановление копии, кнопка — писали бы в один .tmp вперемешку) и os.replace."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save(list_id: str, names: list[str]) -> None:
    write_atomic(path_for(list_id), "\n".join(names) + ("\n" if names else ""))


def load(list_id: str) -> list[str]:
    try:
        with open(path_for(list_id)) as f:
            return [x.strip() for x in f if x.strip()]
    except FileNotFoundError:
        return []


def delete(list_id: str) -> None:
    try:
        os.remove(path_for(list_id))
    except FileNotFoundError:
        pass


class Matcher:
    """Проверка «домен в списке» для «проверки маршрута»: файл списка читается построчно на каждую проверку, а не
    держится в памяти множеством. Кэш множеств оставался в панели навсегда после первой проверки: список в
    300 000 доменов — около 36 МБ на сервере с 1 ГБ (оптимизация 2026-11-21); чтение такого файла — доли секунды,
    а проверку маршрута нажимают руками."""

    def match(self, list_id: str, name: str) -> str | None:
        """То же, что matches(name, set(load(list_id))): самая длинная запись — имя само или ближайший родитель."""
        if len(name) > 254:
            return None
        labels = name.strip(".").lower().split(".")
        want = {".".join(labels[i:]): i for i in range(len(labels))}
        best: tuple[int, str] | None = None
        try:
            with open(path_for(list_id)) as f:
                for line in f:
                    s = line.strip()
                    i = want.get(s) if s else None
                    if i is not None and (best is None or i < best[0]):
                        best = (i, s)
                        if i == 0:
                            break
        except OSError:
            return None
        return best[1] if best else None
