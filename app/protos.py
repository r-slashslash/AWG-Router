"""Протоколы панели и их настройки (1.27.0, этап 2.3; макеты Р1–Р5, устройство С10).

AmneziaWG и WireGuard — два независимых сервера в одной панели (владелец 2026-12-04): у каждого свои настройки на
«Сервере», общее — только там, где оно не мешает настроить каждый отдельно: DNS (владелец 2026-12-10 12:29 — DNS_FIELDS).
Сразу на любое число протоколов: вход SOCKS5 (этап 2.4) — ещё одна строка в PROTOS со своим набором полей, а всё, что
перебирает протоколы, берёт их отсюда.

Где лежат. Настройки AmneziaWG — на прежних местах, прямо в settings: откат ниже 1.27.0 читает их как были. У остальных
протоколов — свой блок settings.<протокол> с теми же именами полей (settings.wg). Выключатель (С7, Р3) — settings.awg_on
у AmneziaWG и settings.<протокол>.on у остальных; нет записи или непонятное значение — включён (вход SOCKS5 — выключен,
DEFAULT_ON); новая установка пишет «выключен» всем трём явно (store.NEW_INSTALL).

Модуль ничего не проверяет и не импортирует из панели: проверки полей — users.py и checks.py (одна на вещь, их зовут и
API, и восстановление копии), здесь — только где поле лежит и что значит его отсутствие."""
from __future__ import annotations

PROTOS = ("awg", "wg", "socks")   # порядок — как на «Сервере»; вход SOCKS5 — этап 2.4
TITLE = {"awg": "AmneziaWG", "wg": "WireGuard", "socks": "SOCKS5"}
# протоколы с конфигами клиентов — серверы VPN: у них адрес сервера в VPN (DNS в конфигах) и адрес в конфигах. У входа SOCKS5
# конфигов нет (логин, пароль и ссылка tg://socks — этап 3.2), а пустой входящий адрес берёт адрес AmneziaWG
# (users.client_host): записывать его в блок SOCKS5 незачем — состояние тех, кто SOCKS5 не включал, не меняется
CONFIGS = ("awg", "wg")

# поля, свои у каждого протокола (С10): адреса входящие и исходящие, «видят контейнеры Docker», «видят друг друга», MTU и
# keepalive в конфигах, ограничение скорости. Порт и подсеть — в конфиге самого сервера, не здесь
ADDR_FIELDS = ("client_host", "extra_hosts", "out_hosts", "out_main")
FIELDS = {p: ADDR_FIELDS + ("docker_visible", "client_to_client", "client_mtu", "client_keepalive", "shaping")
          for p in PROTOS}
# у SOCKS5 свой набор (Р26): ни MTU, ни keepalive, ни «видят друг друга» (пользователи прокси друг друга не видят никогда —
# программа входа отказывает 0x02 в свою подсеть); «Принимать подключения» (Р27, С27; этап 2.4, часть 4) — accept
FIELDS["socks"] = ADDR_FIELDS + ("docker_visible", "shaping", "accept")
# DNS — один на все протоколы (владелец 2026-12-10 12:29; этап 2.4, часть 2б): серверы DNS, «DNS на сервере» и шифрование —
# только в settings, как в 1.26.0 (откат читает их как были), одна программа DNS на клиентов всех протоколов. В блоках
# остальных протоколов их больше нет: у кого они там остались с ветки 1.27.0 (этап 2.3, часть 2б), их один раз убирает
# store.DNS_SHARED. Свои у протокола в DNS — только адрес в конфигах (адрес его сервера в VPN) и путь клиента (его политика)
DNS_FIELDS = ("client_dns", "panel_dns", "panel_dns_enc")
# свои у этого сервера, а не из копии (api/backup.restore_state): адреса машины
OWN = ADDR_FIELDS
# С10: при обновлении (и из копии до 1.27.0) WireGuard один раз получает копию этих настроек AmneziaWG — всё, кроме порта и
# подсети (в его конфиге), MTU 1420 и keepalive 25 (свои значения обычного WireGuard, Р5), «Клиенты видят друг друга» (у
# WireGuard — нет и у обновившихся: видеть друг друга его клиентам раньше было нечем, решение 2026-12-06) и DNS (общий)
COPIED = ADDR_FIELDS + ("docker_visible", "shaping")
# кому копия С10: только WireGuard. Вход SOCKS5 — новый (его ни у кого не было), по умолчанию выключен, и унаследованные
# ограничение скорости или «видят контейнеры Docker» удивили бы; адрес в ссылках без своего — адрес AmneziaWG и так
# (users.client_host). Решение этапа 2.4, части 3б
COPY_TO = ("wg",)

# MTU клиентов по умолчанию: у AmneziaWG — место под маскировку, у обычного WireGuard — его обычное 1420 (Р5)
DEFAULT_MTU = {"awg": 1376, "wg": 1420}
# keepalive по умолчанию: у AmneziaWG — по маскировке (awgserver.default_keepalive), у WireGuard — одно число 25 (Р5)
DEFAULT_KEEPALIVE = {"wg": "25"}
# «Клиенты видят друг друга» без записи: у AmneziaWG поля нет только у обновившихся и в копиях до 1.27.0 — там видели, как
# раньше (новая установка пишет false, store.DEFAULT_STATE); у WireGuard — нет (проверка Ф, Ф1-04; этап 2.2)
DEFAULT_C2C = {"awg": True, "wg": False, "socks": False}
# выключатель без записи (С7, С31): AmneziaWG и WireGuard — включены (у всех, кто обновился, они и работали); вход SOCKS5 —
# **выключен** (решение владельца 2026-12-06, 4А): открытый порт прокси сканеры находят сразу и подбирают пароли — обновление
# порт не открывает, его включают на «Сервере». Новая установка (этап 2.5, часть 3б; владелец 2026-12-13) выключает все три
# **записью** (store.NEW_INSTALL), а не здесь: «записи нет» — это обновившиеся с 1.26.0, у них протоколы выключились бы
DEFAULT_ON = {"socks": False}


# «Принимать подключения» входа SOCKS5 без записи (Р27): обе галочки — «Из интернета» и «Из локальной сети»
ACCEPT_KEYS = ("internet", "local")


def socks_accept(st: dict) -> dict:
    """«Принимать подключения» входа SOCKS5 (С27): {"internet", "local"}. Нет записи — обе (Р27); у галочки без записи или с
    непонятным значением — «да» (так их видит и программа входа: socksinput.Settings); обе «нет» в файле (ручная правка) —
    тоже обе: «ни одной» не бывает (проверка поля — users.check_socks_accept), а «ни одной» молча закрыло бы прокси всем."""
    v = section(st, "socks").get("accept")
    v = v if isinstance(v, dict) else {}
    out = {k: v.get(k, True) is not False for k in ACCEPT_KEYS}
    return out if any(out.values()) else dict.fromkeys(ACCEPT_KEYS, True)


def switch_key(proto: str) -> str:
    """Имя выключателя в блоке протокола: settings.awg_on у AmneziaWG (в settings уже есть чужие поля), on у остальных."""
    return "awg_on" if proto == "awg" else "on"


def section(st: dict, proto: str) -> dict:
    """Блок настроек протокола — только читать: settings у AmneziaWG, settings.<протокол> у остальных (нет или испорчен —
    пустой: значения по умолчанию)."""
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    if proto == "awg":
        return s
    sec = s.get(proto)
    return sec if isinstance(sec, dict) else {}


def edit(st: dict, proto: str) -> dict:
    """Блок настроек протокола для записи (внутри Store.mutate): у остальных протоколов создаётся."""
    s = st.setdefault("settings", {})
    if proto == "awg":
        return s
    if not isinstance(s.get(proto), dict):
        s[proto] = {}
    return s[proto]


def get(st: dict, proto: str, key: str, default=None):
    return section(st, proto).get(key, default)


def is_on(st: dict, proto: str) -> bool:
    """Выключатель протокола (С7): нет записи или непонятное значение — значение протокола по умолчанию (DEFAULT_ON):
    AmneziaWG и WireGuard — включены (ошибка в файле не должна молча закрывать VPN; так и у «Клиенты видят друг друга»),
    вход SOCKS5 — выключен (ошибка в файле не должна молча открывать порт прокси)."""
    dflt = DEFAULT_ON.get(proto, True)
    v = section(st, proto).get(switch_key(proto), dflt)
    return v if isinstance(v, bool) else dflt


def c2c(st: dict, proto: str) -> bool:
    """«Клиенты видят друг друга» протокола (проверка Ф, Ф1-04): запись или — нет её, она испорчена — DEFAULT_C2C (у
    AmneziaWG — да, как до 1.27.0; у WireGuard — нет). Между протоколами — никогда (разные входы, nftgen._c2c_lines)."""
    v = section(st, proto).get("client_to_client", DEFAULT_C2C.get(proto, False))
    return v if isinstance(v, bool) else DEFAULT_C2C.get(proto, False)


def copy_from_awg(st: dict, proto: str) -> bool:
    """С10: настройки AmneziaWG (COPIED) — в блок протокола, где их ещё нет; что уже записано (выключатель из этапа 2.2,
    поправленное в панели), не трогается. True — что-то поменялось."""
    if proto not in COPY_TO:
        return False
    src = section(st, "awg")
    dst = None
    changed = False
    for k in COPIED:
        if k in src and src[k] not in (None, "", [], {}):
            dst = edit(st, proto) if dst is None else dst
            if k not in dst:
                dst[k] = _clone(src[k])
                changed = True
    return changed


def _clone(v):
    if isinstance(v, list):
        return [_clone(x) for x in v]
    if isinstance(v, dict):
        return {k: _clone(x) for k, x in v.items()}
    return v


# ------------------------------------------------------------------ маршрутизация по протоколам (этап 3.1, часть 2; Р14–Р16, С15)
# «По умолчанию» AmneziaWG — на прежнем месте (routing.default, routing.balance), у остальных протоколов — запись в их блоке,
# settings.<протокол>.route: {"default", "balance"}. **Нет записи — туда же, куда AmneziaWG** (владелец 2026-12-19): протокол,
# который включили, не уходит «Напрямую» молча, а у обновившихся ничего не меняется без всякой копии. Записи — не в routing:
# 1.26.0 пишет routing заново при каждом сохранении правил, а блоки протоколов не трогает — после возврата они на месте
ROUTE = "route"
# общее правило «только для …» — поле rule["protos"]: список протоколов (нет поля — для всех, и для тех, что появятся). На
# диске и в копиях — не в правиле, а здесь, по id правила (to_disk): 1.26.0 незнакомые поля правил стирает
RULE_PROTOS = "rule_protos"


def own_route(st: dict, proto: str) -> dict | None:
    """Своя запись «По умолчанию» протокола (у AmneziaWG — routing). None — её нет: идёт туда же, куда AmneziaWG."""
    if proto == "awg":
        return st["routing"]
    r = section(st, proto).get(ROUTE)
    return r if isinstance(r, dict) and isinstance(r.get("default"), str) else None


def route(st: dict, proto: str = "awg") -> dict:
    """«По умолчанию» протокола, каким оно действует: {"default", "balance"?} — только читать."""
    return own_route(st, proto) or st["routing"]


def routes(st: dict) -> list[tuple[str, dict]]:
    """Все записи «По умолчанию»: [(протокол, запись)] — AmneziaWG первым. Всё, что ищет или меняет выход в настройках, — по
    ним, а не по одной routing."""
    out = [("awg", st["routing"])] if isinstance(st.get("routing"), dict) else []
    for p in PROTOS:
        if p != "awg" and (r := own_route(st, p)) is not None:
            out.append((p, r))
    return out


def followers(st: dict) -> list[str]:
    """Протоколы, чьё «По умолчанию» сейчас — запись AmneziaWG: он сам и те, у кого своей записи нет."""
    return [p for p in PROTOS if p == "awg" or own_route(st, p) is None]


def set_route(st: dict, proto: str, default: str, balance: dict | None = None) -> None:
    """Записать «По умолчанию» протокола (внутри Store.mutate); balance None — без балансировки (своя копия: запись, взятая у
    другого протокола, не должна меняться вместе с ней)."""
    if proto == "awg":
        rec = st["routing"]
    else:
        rec = edit(st, proto)[ROUTE] = {}
    rec["default"] = default
    rec.pop("balance", None)
    if balance:
        rec["balance"] = _clone(balance)


def keep_fb(was: dict, rec: dict) -> None:
    """«По умолчанию» протокола было was, стало rec, и балансировку выключили — запомнить её «Если все выходы недоступны»
    (balance.fb): выход по умолчанию и резерв балансировки — одно поле, и выбранный вместо неё выход его занял. С этой пометкой
    балансировку можно вернуть, какой была (бот, routing.balance_back); без неё «Блокировать» молча стало бы резервом нового
    выхода — часто «Напрямую». У включённой пометки нет (checks.balance)."""
    b, old = rec.get("balance"), was.get("balance") or {}
    if not b or b.get("on"):
        return
    if old.get("on"):
        b["fb"] = was["default"]
    elif "fb" in old:
        b["fb"] = old["fb"]


def drop_route(st: dict, proto: str) -> None:
    """Убрать свою запись протокола: снова туда же, куда AmneziaWG."""
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    if proto != "awg" and isinstance(s.get(proto), dict):
        s[proto].pop(ROUTE, None)
        if not s[proto]:
            s.pop(proto)                # блок был только ради неё: у тех, кто SOCKS5 не включал, его нет


def rule_protos(r: dict) -> tuple[str, ...]:
    """Для клиентов каких протоколов общее правило: поле protos или — его нет — все."""
    v = r.get("protos")
    return tuple(p for p in PROTOS if p in v) if isinstance(v, (list, tuple)) and v else PROTOS


def to_disk(st: dict) -> dict:
    """Состояние для state.json и копии: «для кого» общих правил — в settings.rule_protos по id правила, а правило, которое не
    для AmneziaWG, записано **выключенным** (С15): прежний выпуск о протоколах не знает, и «Офис — напрямую» для роутеров
    WireGuard начало бы действовать на всех клиентов AmneziaWG. Таких правил нет — то же самое состояние, без копии."""
    rules = [r for r in (st.get("routing") or {}).get("rules") or () if isinstance(r, dict)]
    if not any(r.get("protos") for r in rules):
        return st
    out = _clone(st)
    marks = out.setdefault("settings", {})[RULE_PROTOS] = {}
    for r in out["routing"]["rules"]:
        ps = r.pop("protos", None)
        if not ps:
            continue
        marks[r["id"]] = {"protos": list(ps)}
        if "awg" not in ps:
            marks[r["id"]]["on"] = r.get("enabled", True)
            r["enabled"] = False
    return out


def marked(st: dict) -> bool:
    """Есть ли в состоянии с диска или из копии отметки «для кого» (from_disk нужен)."""
    s = st.get("settings") if isinstance(st, dict) else None
    return isinstance(s, dict) and RULE_PROTOS in s


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии): отметки — в правила. Правило не для AmneziaWG включено, если было включено у нас или его
    включил человек в прежнем выпуске; чьего id больше нет (правило удалили там) — отметка ни к чему. Неверное — без отметки, но
    выключенным: правило «только WireGuard», ставшее общим, увело бы клиентов AmneziaWG."""
    if not marked(st):
        return st
    marks = st["settings"].pop(RULE_PROTOS)
    if not isinstance(marks, dict):
        return st
    for r in (st.get("routing") or {}).get("rules") or ():
        m = marks.get(r.get("id")) if isinstance(r, dict) and isinstance(r.get("id"), str) else None
        ps = m.get("protos") if isinstance(m, dict) else None
        ps = [p for p in PROTOS if p in ps] if isinstance(ps, list) else []
        if not ps:
            continue
        if len(ps) < len(PROTOS):
            r["protos"] = ps
        if "awg" not in ps and m.get("on") is True:
            r["enabled"] = True
    return st


def fix_routes(st: dict) -> bool:
    """Записи «По умолчанию» протоколов после прежнего выпуска: он о них не знает, и удалённый там выход остаётся в них. Такая
    запись — «Блокировать», а не путь AmneziaWG: мимо выхода, который выбрал человек, его клиенты не идут. При запуске панели и
    для копии, сделанной там же (Щ2.01: копия не восстанавливалась целиком). True — поменялось."""
    ups = {"up:" + u["id"] for u in st.get("upstreams") or () if isinstance(u, dict) and isinstance(u.get("id"), str)}
    changed = False
    for p, r in routes(st):
        if p == "awg":
            continue
        if r["default"].startswith("up:") and r["default"] not in ups:
            r["default"], changed = "block", True
        b = r.get("balance")
        if isinstance(b, dict) and isinstance(b.get("skip"), list) and \
                (keep := [x for x in b["skip"] if f"up:{x}" in ups]) != b["skip"]:
            b["skip"], changed = keep, True
    return changed


def fix_broken(st: dict) -> bool:
    """Записи «По умолчанию», испорченные в файле (state.json правили руками; Щ2.07) — только при запуске, копию с такой записью
    отвергает проверка поля. Запись есть, но не разбирается, — «Блокировать»: own_route счёл бы её «записи нет», и клиенты
    протокола молча пошли бы туда же, куда AmneziaWG, — мимо своего выхода. Балансировка не того вида роняла весь проход: её — прочь,
    а «Напрямую» рядом с ней — «Блокировать» (при балансировке это запасной путь, а не выбранный); пустая (false, 0) — просто
    выключена. Список «не участвует» не того вида — прочь. True — поменялось."""
    s = st.get("settings") if isinstance(st.get("settings"), dict) else {}
    changed = False
    for p in PROTOS:
        if p == "awg":
            box, key = st, "routing"
            if not isinstance(st.get(key), dict):
                continue
        else:
            if s.get(p) is not None and not isinstance(s[p], dict):
                s[p], changed = {ROUTE: {"default": "block"}}, True
            box, key = section(st, p), ROUTE
            if box.get(key) is None:
                continue                    # записи нет: туда же, куда AmneziaWG
        r = box[key]
        if not isinstance(r, dict) or not isinstance(r.get("default"), str):
            if p == "awg":
                r["default"] = "block"
            else:
                r = box[key] = {"default": "block"}
            changed = True
        b = r.get("balance")
        if b is None:
            continue
        if not isinstance(b, dict):
            r.pop("balance")
            if b and r["default"].startswith("direct"):
                r["default"] = "block"
            changed = True
        elif b.get("skip") is not None and not isinstance(b["skip"], list):
            b["skip"], changed = [], True
    return changed
