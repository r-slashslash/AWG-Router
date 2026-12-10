"""Протоколы панели и их настройки (1.27.0, этап 2.3; макеты Р1–Р5, устройство С10).

AmneziaWG и WireGuard — два независимых сервера в одной панели (владелец 2026-12-04): у каждого свои настройки на
«Сервере», общее — только там, где оно не мешает настроить каждый отдельно: DNS (владелец 2026-12-10 12:29 — DNS_FIELDS).
Сразу на любое число протоколов: вход SOCKS5 (этап 2.4) — ещё одна строка в PROTOS со своим набором полей, а всё, что
перебирает протоколы, берёт их отсюда.

Где лежат. Настройки AmneziaWG — на прежних местах, прямо в settings: откат ниже 1.27.0 читает их как были. У остальных
протоколов — свой блок settings.<протокол> с теми же именами полей (settings.wg). Выключатель (С7, Р3) — settings.awg_on
у AmneziaWG и settings.<протокол>.on у остальных; нет записи или непонятное значение — включён.

Модуль ничего не проверяет и не импортирует из панели: проверки полей — users.py и checks.py (одна на вещь, их зовут и
API, и восстановление копии), здесь — только где поле лежит и что значит его отсутствие."""
from __future__ import annotations

PROTOS = ("awg", "wg")            # порядок — как на «Сервере»; этап 2.4 — "socks"
TITLE = {"awg": "AmneziaWG", "wg": "WireGuard"}

# поля, свои у каждого протокола (С10): адреса входящие и исходящие, «видят контейнеры Docker», «видят друг друга», MTU и
# keepalive в конфигах, ограничение скорости. Порт и подсеть — в конфиге самого сервера, не здесь
ADDR_FIELDS = ("client_host", "extra_hosts", "out_hosts", "out_main")
FIELDS = {p: ADDR_FIELDS + ("docker_visible", "client_to_client", "client_mtu", "client_keepalive", "shaping")
          for p in PROTOS}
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

# MTU клиентов по умолчанию: у AmneziaWG — место под маскировку, у обычного WireGuard — его обычное 1420 (Р5)
DEFAULT_MTU = {"awg": 1376, "wg": 1420}
# keepalive по умолчанию: у AmneziaWG — по маскировке (awgserver.default_keepalive), у WireGuard — одно число 25 (Р5)
DEFAULT_KEEPALIVE = {"wg": "25"}
# «Клиенты видят друг друга» без записи: у AmneziaWG поля нет только у обновившихся и в копиях до 1.27.0 — там видели, как
# раньше (новая установка пишет false, store.DEFAULT_STATE); у WireGuard — нет (проверка Ф, Ф1-04; этап 2.2)
DEFAULT_C2C = {"awg": True, "wg": False}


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
    """Выключатель протокола (С7): нет записи или непонятное значение — включён (ошибка в файле не должна молча закрывать
    VPN; так и у «Клиенты видят друг друга»)."""
    v = section(st, proto).get(switch_key(proto), True)
    return v if isinstance(v, bool) else True


def c2c(st: dict, proto: str) -> bool:
    """«Клиенты видят друг друга» протокола (проверка Ф, Ф1-04): запись или — нет её, она испорчена — DEFAULT_C2C (у
    AmneziaWG — да, как до 1.27.0; у WireGuard — нет). Между протоколами — никогда (разные входы, nftgen._c2c_lines)."""
    v = section(st, proto).get("client_to_client", DEFAULT_C2C.get(proto, False))
    return v if isinstance(v, bool) else DEFAULT_C2C.get(proto, False)


def copy_from_awg(st: dict, proto: str) -> bool:
    """С10: настройки AmneziaWG (COPIED) — в блок протокола, где их ещё нет; что уже записано (выключатель из этапа 2.2,
    поправленное в панели), не трогается. True — что-то поменялось."""
    if proto == "awg":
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
