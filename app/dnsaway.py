"""DNS клиентов, когда панели нет (защита «В» владельца 2026-12-10 18:42; этап 2.4, часть 2д).

С «DNS на сервере» в конфиге клиента — только адрес сервера в VPN, дважды (часть 2г: иначе Chrome уходил на свой DoH). На
этом адресе отвечает программа DNS панели. Где панели нет, а клиенты работают дальше, там не отвечает никто — имён нет
(раньше выручал второй адрес конфига, первый из «Серверов DNS»):
- «Когда панель останавливают → Вернуть всё напрямую» (on_stop = restore): панель остановлена или обновляется, сервер или
  маршрутизатор запускается без неё (перезагрузка, перезапуск Docker) — оба режима;
- удаление панели с оставленным сервером AmneziaWG.
Там запросы клиентов **к адресу сервера** (порт 53, UDP и TCP) уходят первому серверу из «Серверов DNS» напрямую, обычным
DNS — перенаправлением в ядре. DNS, вписанный в устройство, идёт, куда шёл («Вернуть всё напрямую»). Приоритет — после
перехвата панели (`c_dns` — dstnat, страж входа — dstnat - 1): пока правила панели стоят, отвечает её программа, даже если эта
таблица осталась (нат решает первое перенаправление — потому `c_dns` берёт и запросы к самому адресу сервера, Ч1б.01).
Ядро решает один раз на соединение: клиент, который спрашивает DNS с одного порта, шёл бы прежним путём, пока шлёт, — его
записи убирают там же, где меняется путь (routernet.flush_dns, Ч1б.03).

Кто ставит: остановка панели с «Вернуть всё напрямую» (Engine.shutdown); при запуске без панели — режим хоста: файл
`awgr-away-<интерфейс>.nft` рядом с конфигом сервера, его ставит служба, пока таблицы панели нет (system.UNIT_TEXT,
wginput.unit_text), маршрутизатор — в своём файле «до панели» (routernet.restore_ruleset); удаление с оставленным сервером
(app.uninstall): хост — тот же файл и служба, свой контейнер — файл рядом с конфигом (его ставит start.sh без стража),
контейнер не панелью — строка установщика, что вписать в конфиги. Кто убирает: проход панели, применивший свои правила
(режим хоста — таблица; свой вход — файл и таблица, `routernet.clean_input`), «Вернуть всё напрямую» выключили (файлы),
откат (app.leave), удаление и переход режима (teardown, routernet.dismantle).
Таблица новая — сразу inet (правило «готово к IPv6»); адреса — любого вида, перенаправление — того же вида, что сервер DNS."""
from __future__ import annotations

import ipaddress
import os
import re

from . import config

TABLE = "awgr_away"
FILE = "awgr-away-{iface}.nft"        # = system.AWAY_NAME (служба ставит его при запуске без панели)
PRIO = "dstnat + 10"            # после перехвата панели (c_dns — dstnat) и стража входа (dstnat - 1)
_IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")
_TOKEN = "@LINK@"               # имя интерфейса связи маршрутизатора (routernet.LINK_TOKEN): подставит router.sh


def server(st: dict) -> str | None:
    """Кому отдавать запросы без панели — первый сервер из «Серверов DNS» (обычным DNS), пока «DNS на сервере» включён.
    Выключен — None: тогда в конфигах сами серверы DNS, адреса сервера там нет."""
    from . import users
    s = (st or {}).get("settings") or {}
    if not s.get("panel_dns"):
        return None
    for d in users.client_dns(s):
        try:
            return str(ipaddress.ip_address(d))
        except ValueError:
            continue
    return None


def _addr(a) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(a).strip())
    except ValueError:
        return None


def rule(ifaces, daddrs, srv: str, family: bool = True) -> str | None:
    """Строки перенаправления (UDP и TCP — по одной: файл службы загружает nft самой системы, а прежний — 0.9.3, Ubuntu 20.04 — подмену
    порта для обоих сразу не понимает, и вся таблица не вставала): с интерфейсов клиентов к адресам сервера, порт 53 (TCP и UDP) → srv:53. Адреса — того же вида,
    что srv (IPv4 к IPv6 не перенаправить); их нет — None. family — в таблице inet (`dnat ip to`), иначе в таблице ip
    (маршрутизатор: `dnat to`)."""
    s = _addr(srv)
    names = [i for i in dict.fromkeys(ifaces or ()) if i == _TOKEN or _IFACE_RE.match(str(i))]
    if s is None or not names:
        return None
    got = sorted({a for a in map(_addr, daddrs or ()) if a is not None and a.version == s.version}, key=int)
    if not got:
        return None
    fam = "ip" if s.version == 4 else "ip6"
    to = f"{s}:53" if s.version == 4 else f"[{s}]:53"
    iif = f'"{names[0]}"' if len(names) == 1 else "{ " + ", ".join(f'"{n}"' for n in names) + " }"
    dst = str(got[0]) if len(got) == 1 else "{ " + ", ".join(map(str, got)) + " }"
    return "\n\t\t".join(f"iifname {iif} {fam} daddr {dst} {p} dport 53 dnat {fam + ' ' if family else ''}to {to}" for p in ("udp", "tcp"))


def ruleset(ifaces, daddrs, srv: str | None) -> str | None:
    """Таблица inet TABLE: заменяет прежнюю целиком (повтор — безвредно). Нечего перенаправлять — None."""
    line = rule(ifaces, daddrs, srv) if srv else None
    if not line:
        return None
    return (f"table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n"
            f"\tchain dns {{\n\t\ttype nat hook prerouting priority {PRIO}; policy accept;\n"
            f"\t\t{line}\n\t}}\n}}\n")


def chain(link: str, router_ip: str, srv: str | None) -> str:
    """Цепочка в таблице маршрутизатора с «Вернуть всё напрямую» (routernet.restore_ruleset): страж входа ведёт порт 53
    клиентов к адресу маршрутизатора — отсюда первому серверу DNS. Нечего — пустая строка (текст таблицы как до части 2д)."""
    line = rule([link], [router_ip], srv, family=False) if srv and router_ip else None
    if not line:
        return ""
    return (f"\tchain c_away {{\n\t\ttype nat hook prerouting priority {PRIO}; policy accept;\n"
            f"\t\t{line}\n\t}}\n")


def file_path(folder: str, iface: str) -> str:
    return os.path.join(folder, FILE.format(iface=iface))


def table_drop(t, tries: int = 2) -> bool:
    """Таблица — прочь из сети хоста. → True, когда её точно нет: nft её удалил или ответил «нет такой». Не ответил за срок или
    отказал — ещё раз (Ч1б.01: молчание nft при откате принимали за «убрана», и имена клиентов шли мимо прежней панели)."""
    for _ in range(tries):
        try:
            p = t.ns(["nft", "delete", "table", "inet", TABLE], check=False, timeout=15)
        except FileNotFoundError:
            return True                 # nft нет — нет и таблицы от него
        except Exception:  # noqa: BLE001 — не ответил
            continue
        if p.returncode == 0 or "No such file" in (p.stderr or ""):
            return True
    return False


def host_drop(t, folders=(), tries: int = 2) -> bool:
    """Режим хоста: таблица — прочь из сети хоста, файлы — из папок серверов (откат, удаление, переход режима). Чего нет —
    ничего. t — HostTarget (ns — сеть хоста, host_path — путь на диске хоста). → False: таблица могла остаться."""
    gone = table_drop(t, tries)
    for d in folders or (config.HOST_AWG_DIR,):
        for iface in (config.AWG_IFACE or "awg0", config.WG_IFACE):
            try:
                os.unlink(t.host_path(file_path(d, iface)))
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                pass
    return gone
