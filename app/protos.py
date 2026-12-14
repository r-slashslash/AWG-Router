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
