"""Removes the panel's routing (nftables table, ip rules, tunnels) from the AWG server, and the server addresses
the panel added itself (and its Docker networks for them). In container mode (1.27.0) the router container with all
its rules and tunnels, its link network and the guard of the AmneziaWG container go; our own AmneziaWG container is
restarted, so it does its own NAT again.

Run while the panel is stopped:  docker compose run --rm awg-router python3 -m app.uninstall
The AmneziaWG server itself and its clients are left untouched — unless the installer removes it too (AWGR_DROP=1): then a
server on the host is stopped before the panel's rules go (Н21), our own container is stopped instead of restarted (Н22), and
one switched off in the panel is not started. The
panel's Let's Encrypt validation file in nginx or Apache (webfront.py) is removed too.

The exit code matters: not 0 — the installer runs this once more, then stops the removal (Ч4а.09). So it is safe to run again after
any step, also with the router gone already.
"""
from __future__ import annotations

import os
import signal
import sys

from . import awgserver, config, dnsaway, routernet, system, uitext, users, webfront
from .engine import Engine
from .i18n import msg_of
from .store import Store


def rev_drop(eng) -> None:
    """Обратные выходы (PR #71; этап 3.1, часть 6а): туннели, оставшиеся в сети хоста (режим хоста; в режиме контейнера — только
    оборванный переезд), и правило INPUT их порта — прочь: порт без панели ждал бы звонка до перезагрузки."""
    from . import revexit
    try:
        for line in revexit.leave_host(system.HostTarget(config.AWG_IFACE or "awg0"), eng.store.snapshot()):
            print(line[:1].upper() + line[1:])
    except Exception as e:  # noqa: BLE001 — удаление идёт дальше
        print(f"Could not remove the reverse exits from the host: {uitext.text('en', msg_of(e))}")


def main() -> int:
    signal.signal(signal.SIGHUP, signal.SIG_IGN)     # обрыв SSH не обрывает снятие на полпути (проверка Ф, Ф2-04)
    try:
        webfront.remove()        # свой файл проверки Let's Encrypt в nginx / Apache, если добавляли
    except Exception as e:  # noqa: BLE001
        print(f"Could not remove the Let's Encrypt validation file from the web server: {e}")
    eng = Engine(Store())
    try:
        gone = eng.remove_own_addrs()     # адреса, которые добавила панель (1.25.0), и её сети Docker
        if gone:
            print("Removed the panel's server addresses: " + ", ".join(gone))
    except Exception as e:  # noqa: BLE001
        print(f"Could not remove the panel's server addresses: {e}")
    if config.AWG_MODE == "container" or (config.AWG_MODE == "auto"
                                          and (routernet.present() or system.find_amnezia_any())):
        # режим контейнера 1.27.0: маршрутизатор с его правилами и выходами — прочь целиком, стража со входа — тоже. Не
        # через discover(): он создал бы маршрутизатор и связь заново, если их уже нет (повторное удаление), а без образа
        # маршрутизатора закрывал вход («нет дороги — не своим NAT»), который открыть уже некому: удаление «оставить
        # сервер», оборванное в последние секунды, а потом повторённое, оставляло без VPN всех (Ч6.02) — поэтому в режиме
        # контейнера (и auto с контейнером: новая установка, оборванная посреди переноса, режима ещё не знает) сюда и
        # тогда, когда от устройства 1.27.0 ничего нет: снять ещё раз безвредно. Остановленный
        # вход — тоже (Ф2-02): отключить от связи и убрать его файлы стража, но не запускать
        name = system.find_amnezia_any()
        srv = None
        if name:
            try:
                srv = system._container_target(name)
            except system.SysError as e:
                print(f"AmneziaWG container {name}: {uitext.text('en', msg_of(e))}")   # текст, не ключ (Х1-05)
        # DNS клиентов оставленного сервера (этап 2.4, часть 2д, защита «В»): свой вход — файлом, его ставит start.sh без стража;
        # поставленный не панелью — строка, что вписать в конфиги
        own, text, addr, dns = False, None, None, None
        try:
            d = routernet.input_dir(name) if name else None
            own = bool(d)
            conf = srv.read_file(srv.conf_path) if srv is not None else _read(os.path.join(d, "awg0.conf")) if d else None
            text, addr, dns = away_of(eng.store.snapshot(), conf, srv.iface if srv is not None else "awg0")
        except Exception as e:  # noqa: BLE001 — удаление идёт дальше: у клиентов просто нет имён без панели (как до части 2д)
            print(f"DNS of the clients without the panel: {uitext.text('en', msg_of(e))}")
        # «убрать и сервер» (Н22): свой вход — не перезапуск своим NAT (до docker rm установщика клиенты шли бы мимо выходов), а
        # остановка
        for line in routernet.dismantle(name, srv, away=text if own else None, restart=not dropping(), stop=dropping()):
            print(sentence(line))
        if name and not own and dns and not dropping():
            print(f"DNS on the server goes with the panel: the clients of {name} whose configs name "
                  f"{addr or 'the server'} as DNS get no names now. Give them configs with DNS = {dns} (the first of the "
                  "DNS servers in the panel's settings) or another DNS server")
        # контейнер приложения, который стоит только из-за выключенного панелью автозапуска (перезагрузка без панели), — как
        # запустил бы его Docker: панели больше не будет (этап 2.2, часть 2б)
        for line in system.start_app_left():
            print(line)
        # выключенный в панели AmneziaWG (этап 2.3, часть 1б) — снова включён: включать его в панели будет негде; уходит и сам
        # сервер — не запускать (awg_left)
        for line in awg_left():
            print(line)
        if srv is not None and not dropping():
            disabled_note(srv)
        return 0
    # режим хоста (этап 2.2, часть 3): служба WireGuard на хосте работает только с панелью — прочь первой, раньше правил
    # панели (без них её клиенты шли бы NAT из её PostUp мимо выходов); ключи и клиенты остаются в папке сервера (или уходят
    # с папкой панели — вопрос установщика)
    from . import socksbox, wginput
    # вход SOCKS5 (этап 2.4, часть 3в) — тоже первым: его открытый порт без панели не ведёт никуда, а программа принимает
    # логины. Пользователи остаются в его папке (или уходят с папкой панели — вопрос установщика); не убрался — его уберёт
    # установщик (router_down)
    try:
        # и его кабель к хосту, пересылка и NAT его подсети (режим хоста, часть 3в2) — и когда контейнера уже нет
        for line in socksbox.remove(host=True):
            print(sentence(line))
    except Exception as e:  # noqa: BLE001 — удаление идёт дальше
        print(f"Could not remove the SOCKS5 input: {uitext.text('en', msg_of(e))}")
    try:
        for line in wginput.remove_host():
            print(sentence(line))
    except Exception as e:  # noqa: BLE001
        # удаление идёт дальше — правила панели снимаются в любом случае (проверка Ц, Ц3-03); службу добирает установщик
        # (router_down → wg_host_down): не остановил и он (systemd отказал) — её интерфейс прочь, при загрузке она не
        # запускается, человеку — строка (Ц3-01)
        print(f"Could not remove the WireGuard server on the host: {uitext.text('en', msg_of(e))}")
    try:
        eng.target = system.discover()
    except Exception as e:  # noqa: BLE001
        print(f"AWG server not found, nothing to clean ({uitext.text('en', msg_of(e))})")      # текст, не ключ (Ч1б.05)
        return 0
    if not eng.target.exists:
        if config.AWG_MODE == "host":
            # сервера AmneziaWG на хосте нет, а панель вела WireGuard или SOCKS5 (решения Ч, Ч2а2.01: и без него): её правила и
            # туннели выходов на хосте — всё равно прочь (как в leave.leave_host), а не «нечего убирать» до перезагрузки
            eng.teardown()
            routernet.clean_input(eng.target)
            rev_drop(eng)
            print("Routing rules removed from the host")
        else:
            print("AWG server not found, nothing to clean")
        return 0
    if dropping() and isinstance(eng.target, system.HostTarget):
        stop_host_server(eng.target)        # Н21: сервер — раньше правил панели
    eng.teardown()
    # туннели выходов, которых свежий Engine не знает: панель, убитая без остановки, оставляет их в ядре (выходы WireGuard —
    # теперь и там, где сервер на amneziawg-go), и без неё они стучались бы к своим серверам до перезагрузки
    try:
        routernet.drop_tunnels(eng.target)
    except Exception as e:  # noqa: BLE001 — удаление идёт дальше
        print(f"Could not remove the tunnels to exits: {uitext.text('en', msg_of(e))}")
    rev_drop(eng)
    print(f"Routing rules removed from {eng.target.name}")
    # DNS клиентов оставленного сервера (этап 2.4, часть 2д, защита «В»): файл рядом с конфигом — его ставит служба при
    # каждом запуске (system.UNIT_TEXT: таблицы панели больше нет), и сейчас
    t = eng.target
    try:
        text, addr, dns = away_of(eng.store.snapshot(), t.read_file(t.conf_path), t.iface)
    except Exception as e:  # noqa: BLE001 — удаление идёт дальше (как до части 2д: без панели у клиентов нет имён)
        text, addr, dns = None, None, None
        print(f"DNS of the clients without the panel: {uitext.text('en', msg_of(e))}")
    if text:
        try:
            t.write_file(dnsaway.file_path(os.path.dirname(t.conf_path), t.iface), text, 0o600)
            t.ns(["nft", "-f", "-"], input=text, timeout=30)
            routernet.flush_dns(t, [system._client_net(t)])     # спрашивающие с одного порта — тоже сразу (Ч1б.03)
            print(f"DNS queries of the clients to the server's own address ({addr}) go to {dns} (the first of the DNS "
                  "servers in the panel's settings) without the panel")
        except Exception as e:  # noqa: BLE001
            print(f"Could not set up DNS of the clients without the panel: {e}. Their configs name {addr} as DNS — give "
                  f"them configs with DNS = {dns}")
    for line in awg_left():                 # выключенный в панели AmneziaWG — снова включён (этап 2.3, часть 1б)
        print(line)
    if not dropping():
        disabled_note(eng.target)
    return 0


# Отметка «удаление остановило сервер на хосте, чтобы убрать его» — в его папке (install.sh: HOST_STOP_MARK). Удаление, оборванное
# после остановки, а повторённое с ответом «оставить», по ней запускает сервер снова (иначе «Done. The AmneziaWG server keeps
# running» — при остановленном и выключенном сервере); «убрать» уносит её вместе с папкой
STOP_MARK = "awgr-uninstall-stop"


def stop_host_server(t) -> None:
    """Н21 (этап 2.4, часть 6б; тестовый VPS части 6): удаление «убрать и сервер» в режиме хоста. Правила панели снимались
    раньше, чем установщик останавливал сервер на хосте, — около 1,4 с его клиенты шли в интернет напрямую (NAT из его PostUp),
    мимо выходов: 5 ответов сайта за мёртвым выходом, дважды из двух. Теперь сервер — первым, как служба WireGuard
    (`wginput.remove_host`) и переход в режим контейнера (`leave.leave_host`): `systemctl disable --now` (сначала автозапуск,
    PostDown убирает его NAT); systemd отказал или висит — интерфейс, его NAT и ссылку автозапуска снимает панель
    (system.unit_off), строка.
    Цель нашлась до остановки (по конфигу на диске), поэтому правила панели снимаются и после неё."""
    unit = getattr(t, "unit", None) or f"awg-quick@{t.iface}"
    try:
        t.write_file(os.path.join(os.path.dirname(t.conf_path), STOP_MARK), "", 0o600)
    except Exception as e:  # noqa: BLE001 — сервер останавливается и без отметки
        print(f"Could not mark the AmneziaWG server on the host as stopped by the uninstall: {e}")
    left = False
    try:
        stopped = system.unit_off(t.native, unit, t.iface, system._host_conf(t), quick="awg-quick")
    except Exception as e:  # noqa: BLE001 — удаление идёт дальше
        print(uitext.text("en", msg_of(e)))
        stopped, left = False, True
    if stopped:
        print(f"The AmneziaWG server on the host ({unit}) is stopped: it goes with the panel")
        return
    print(f"The AmneziaWG server on the host ({unit}) could not be stopped: "
          + ("" if left else "its interface is taken down, and ") + "it no longer starts at boot")


def awg_left() -> list[str]:
    """AmneziaWG, выключенный в панели (этап 2.3, часть 1б): удаление включает его снова — включать его в панели будет негде.
    Но если установщик убирает и сам сервер (AWGR_DROP=1), запускать его нельзя: правила панели уже сняты, и до того, как
    установщик его уберёт, его клиенты шли бы его NAT мимо выходов (та же щель, что Н21) — только запись выключателя прочь
    (новая установка с теми же настройками иначе прочла бы «выключен» о сервере, которого нет)."""
    if not dropping():
        return system.awg_on_left()
    system.awg_off_drop()
    return []


def sentence(line: str) -> str:
    """Строка снятия устройства — с заглавной буквы. Не str.capitalize(): она делает остальные строчными, и человек читал
    «Dns queries … first dns server», «The wireguard input …» (этап 2.4, часть 2д2)."""
    return line[:1].upper() + line[1:]


def dropping() -> bool:
    """Установщик убирает и сам сервер (ответ «Remove them too»): DNS его клиентов не нужен."""
    return os.environ.get("AWGR_DROP") == "1"


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def away_of(st: dict, conf: str | None, iface: str) -> tuple[str | None, str | None, str | None]:
    """DNS клиентов сервера, оставленного удалением (dnsaway; этап 2.4, часть 2д): с «DNS на сервере» в их конфигах только
    адрес сервера в VPN, а программы DNS панели больше нет — запросы к нему первому серверу из «Серверов DNS». → (таблица
    или None, адрес сервера в VPN, сервер DNS); сервер убирают (AWGR_DROP) или «DNS на сервере» выключен — (None, …, None)."""
    dns = None if dropping() else dnsaway.server(st)
    try:
        addr = users.panel_dns_addr(awgserver.parse(conf or ""))
    except Exception:  # noqa: BLE001
        addr = None
    if not dns:
        return None, addr, None
    return (dnsaway.ruleset([iface], [addr], dns) if addr else None), addr, dns


def disabled_note(t) -> None:
    """Клиенты, которых выключила панель (срок, лимит, кнопка), выключены и после удаления панели: без неё их
    включают только правкой конфига сервера — приложение AmneziaVPN этот вид записи не знает (П67)."""
    try:
        off = [p for p in awgserver.parse(t.read_file(t.conf_path) or "").peers if not p.enabled]
    except Exception:  # noqa: BLE001
        return
    if off:
        print(f"{len(off)} client(s) turned off by the panel (expired, over the traffic limit or turned off by hand) "
              f"stay off. To turn one on without the panel: in {t.conf_path} on {t.name} remove the line "
              f"{awgserver.DISABLED_MARK} and the \"# \" at the start of that client's lines, then restart the AWG server")


if __name__ == "__main__":
    sys.exit(main())
