"""Возврат ниже 1.27.0 (откат) или в режим хоста: устройство 1.27.0 — маршрутизатор `awg-router-net`, сеть связи, страж
входа — снимается, всё снова в контейнере AmneziaWG.

    docker compose run --rm --no-deps -T awg-router python3 -m app.leave [--free]
    … python3 -m app.leave --host           # режим хоста → режим контейнера: сервер AmneziaWG на хосте останавливается
    … python3 -m app.leave --start NAME     # остановленный контейнер AmneziaWG — запуск за закрытым портом

Запускает установщик уходящей версии (1.27.0+) до exec старого, под замком автозапуска, когда панель уже остановлена:
иначе её проход заново создал бы маршрутизатор и стража. Без --free во вход сначала ставятся правила «до панели»
прежнего вида (выходы — блок, «Напрямую» — NAT самого контейнера), свой контейнер получает их файлом (его start.sh старой
версии ставит их до сервера); прежняя панель потом заменит их своими. --free — режим хоста: вход панель больше не ведёт,
он работает как без неё. Ничего от 1.27.0 нет — ничего не делает.

Остановленный вход (проверка Ф, Ф2-02, Ф2-03): откат запускает его сам, пока связь и маршрутизатор ещё есть, и под
защитой — порт закрыт воротами, правила «до панели» прежнего вида встают раньше, чем ворота откроются. Иначе его запускал бы
установщик старой версии — без ворот и до правил (клиенты контейнера не панелью секунды шли мимо выходов), а со снятой
сетью связи Docker не запускал его вовсе. Не поднялся: свой — с закрытым файлом правил «до панели» (клиенты ждут прежнюю
панель, а не идут своим NAT), поставленный не панелью — откат не начинается (его прежняя версия не запустила бы тоже,
а панель была бы уже остановлена). --free (и удаление, app.uninstall) остановленный вход не запускает, пока снимает
устройство: только отключает от связи и убирает файлы стража. После снятия — запускает только контейнер приложения,
который стоит из-за выключенного панелью автозапуска (перезагрузка без панели), как запустил бы его Docker
(system.start_app_left, этап 2.2, часть 2б).

Выключенный в панели AmneziaWG (этап 2.3, часть 1б; С17) откат включает: прежняя версия выключателя не знает. Контейнер —
прежняя политика перезапуска и запуск, как у любого остановленного входа; служба на хосте — `systemctl enable --now`; и
выключатель в настройках — снова «включён». Переход в режим хоста (--free) его не включает: выключатель действует и там.

Вход WireGuard (этап 2.2, С17) уходит первым — и работающий, и остановленный, без запуска: прежняя версия его не знает, а
его ключи и клиенты остаются в папке до возврата на 1.27.0. Не убрался — отката нет. В режиме хоста (часть 3) так же —
его служба на хосте (wginput.remove_host): выключена, остановлена (PostDown убирает её NAT и пересылку), файл службы прочь.
"""
from __future__ import annotations

import argparse
import glob
import os
import signal
import subprocess
import sys
import time
import urllib.parse

from . import awgserver, config, inaddr, routernet, system, uitext
from .i18n import msg_of

START_SECS = 20                 # сколько ждать, что запущенный откатом вход заработал
# и команда, которая не уложилась в срок: иначе при откате человек видел «Traceback…» вместо причины (Я8б.08)
FAILED = (system.SysError, OSError, subprocess.SubprocessError)


def _say(e: BaseException) -> str:
    """Причина для человека, по-английски (установщик говорит только по-английски): у ошибки с сообщением панели — его
    текст, а не ключ (str сообщения — для журнала: «sys.container_stopped name=…», проверка Х, Х1-05)."""
    return uitext.text("en", msg_of(e))


def start_input(name: str):
    """Остановленный вход — запустить под защитой: ворота порта (как любой запуск такого контейнера панелью; правила
    ставит dismantle, он же открывает ворота), свой start.sh 1.27.0 ставит стража из файла. → ContainerTarget или None
    (не поднялся: снова остановлен, ворота открыты).

    Уже работает — не трогать: его запустила панель, которая вернулась сама после перезагрузки (переход режима, оборванный
    выключением; решения Ч, часть 3б). Docker на такой запуск отвечает кодом 304, и это принималось за отказ: вход
    останавливали, а панель считала его остановленным человеком — VPN у его клиентов не было до следующей перезагрузки."""
    q = urllib.parse.quote(name)
    info = system.docker_get(f"/containers/{q}/json") or {}
    if (info.get("State") or {}).get("Running"):
        try:
            return system._container_target(name)
        except system.SysError as e:
            print(f"AmneziaWG container {name} runs, but its server can't be read: {_say(e)}")
            return None
    if system.gate_close(system._udp_ports(info)) is False:         # без срока (Х1-07): панель остановлена, снимет dismantle
        print(f"AmneziaWG container {name} is not started: its port could not be closed ({system._gate.get('why')})")
        return None                     # за открытым портом не запускать (Я1б.12); как стоял, так и стоит
    try:
        system.docker_api("POST", f"/containers/{q}/start", timeout=40)
        end = time.monotonic() + START_SECS
        while True:
            try:
                return system._container_target(name)
            except system.SysError as e:
                st = ((system.docker_get(f"/containers/{q}/json") or {}).get("State") or {}).get("Status")
                if st in ("exited", "dead") or time.monotonic() >= end:
                    raise system.SysError(f"{_say(e)} (status: {st})") from e
            time.sleep(1)
    except FAILED as e:
        print(f"AmneziaWG container {name} is stopped and does not start: {_say(e)}")
        try:
            system.docker_api("POST", f"/containers/{q}/stop?t=3", timeout=30)   # как был: остановленным
        except FAILED:
            pass
        system.gate_open(always=True)
        return None


def rev_drop() -> None:
    """Обратные выходы (PR #71; этап 3.1, часть 6а): прежняя версия их конфиг не разберёт — их туннели в сети хоста (режим хоста; в
    режиме контейнера — только оборванный переезд) и правило INPUT их порта прочь: иначе порт ждал бы звонка до перезагрузки."""
    from . import revexit
    from .store import Store
    try:
        for line in revexit.leave_host(system.HostTarget(config.AWG_IFACE or "awg0"), Store().snapshot()):
            print(line[:1].upper() + line[1:])
    except Exception as e:  # noqa: BLE001 — откату не мешает: туннель без панели никого никуда не ведёт
        print(f"Could not take the reverse exits off the host: {_say(e)}")


def _awg_setting_on() -> None:
    """Откат включил AmneziaWG — и выключатель в настройках: иначе снова вперёд на 1.27.0 выключил бы его заново, хотя
    после отката он работал (С17: «откат включает AmneziaWG»)."""
    try:
        from .store import Store
        Store().mutate(lambda st: st.setdefault("settings", {}).pop("awg_on", None))
    except Exception as e:  # noqa: BLE001
        print(f"Could not mark AmneziaWG as on in the panel's settings: {_say(e)}")


def _aside_net(t) -> str | None:
    """Подсеть клиентов сервера AmneziaWG, чья папка на хосте уже отложена (переезд в контейнер, новый сервер вместо него): из самой
    свежей отложенной — `<папка>.moved-<дата>` или `.removed-<дата>` (install.sh, host_server_aside)."""
    d, conf = config.HOST_AWG_DIR.rstrip("/"), f"{t.iface}.conf"
    aside = [p for how in ("moved", "removed") for p in glob.glob(t.host_path(f"{glob.escape(d)}.{how}-*"))]
    for p in sorted(aside, key=lambda p: p.rsplit(f"{os.path.basename(d)}.", 1)[-1].split("-", 1)[-1], reverse=True):
        try:
            net = awgserver.parse(system.read_text(os.path.join(p, conf))).network
        except Exception:  # noqa: BLE001 — нет файла, не читается, испорчен: следующая
            continue
        if net:
            return str(net.network)
    return None


def leave_host() -> int:
    """Режим хоста → режим контейнера (`awg-router reconfigure`, «Этот контейнер»; этап 2.3, часть 5а, решение владельца
    2026-12-09 «В: всегда останавливать»). Сервер AmneziaWG на хосте вела панель режима хоста — без неё он работал на её
    замороженных правилах, а после перезагрузки на правилах «до панели»: лимиты, сроки и выключатель до его клиентов не
    доходили, клиенты с выходами шли напрямую (с 1.26.0). Теперь он останавливается и не встаёт при загрузке (служба выключена;
    её PostDown убирает его NAT), конфиг с ключами и клиентами остаётся на месте — `awg-router reconfigure` → «The AmneziaWG
    server on the host» вернёт его. Потом — всё, что панель ставила на хост: её таблицы, ip rule выходов и адресов, туннели
    выходов (модуль ядра держит их и без панели — они стучались бы к выходным серверам рядом с туннелями маршрутизатора с теми
    же ключами), очереди скорости, файлы «до панели». Порядок — сервер первым, правила потом: наоборот его клиенты на миг
    шли бы NAT из его PostUp мимо выходов (как у службы WireGuard, С17). Служба WireGuard хоста уходит раньше — оболочкой
    (`wg_host_down`). Остановить не вышло (systemd отказал) — интерфейс прочь, ссылка автозапуска прочь, строка, код 1.

    Сервер хоста перенесён в свой контейнер (установщик, move_host; этап 2.3, часть 6б, Н5 — ответ владельца «В») или вместо
    него поставлен новый (retire_host_server): служба уже остановлена, папка сервера отложена — сервера на хосте нет
    (`t.exists` ложно), и здесь только правила панели, туннели выходов и файлы «до панели». До части 6б в этих случаях сюда
    не заходили вовсе: туннели выходов режима хоста стучались к выходным серверам рядом с туннелями маршрутизатора с теми же
    ключами до перезагрузки. Запись выключенного на хосте перенос уже переписал на свой контейнер — её не трогать."""
    from . import socksbox, wginput
    from .engine import Engine
    from .store import Store
    iface = config.AWG_IFACE or "awg0"
    t = system.HostTarget(iface)
    rc = 0
    # вход SOCKS5 режима хоста (этап 2.4, часть 3в2) — первым: его открытый порт без панели никуда не ведёт, а его контейнер с
    # концом кабеля к хосту в режиме контейнера не годится (пару к мосту маршрутизатора с тем же именем туда не положить) —
    # панель режима контейнера сделает его заново из той же папки: те же пользователи и порт. И кабель, пересылка и NAT его
    # подсети на хосте
    try:
        for line in socksbox.remove(host=True, native=t.native):
            print(line[:1].upper() + line[1:])
    except Exception as e:  # noqa: BLE001 — переход идёт дальше: его кабель и пересылка уже убраны (host_down — первым), а
        # контейнер с меткой режима хоста панель режима контейнера сделает заново (socksbox._fits) — установщик убрал его и раньше
        print(f"Could not remove the SOCKS5 input of host mode: {_say(e)} — the panel makes it again for container mode")
    if t.exists:
        unit = f"awg-quick@{iface}"
        try:
            stopped, left = system.unit_off(t.native, unit, iface, system._host_conf(t), quick="awg-quick"), False
        except Exception as e:  # noqa: BLE001 — переход идёт дальше: правила панели снимаются в любом случае
            print(_say(e))
            stopped, left = False, True
        if not stopped:
            print(f"The AmneziaWG server on the host ({unit}) could not be stopped: "
                  + ("" if left else "its interface is taken down, and ") + "it no longer starts at boot. Stop it by hand: "
                  f"systemctl disable --now {unit}")
            rc = 1
        else:
            print(f"The AmneziaWG server on the host is stopped; its keys and clients stay in {config.HOST_AWG_DIR} "
                  "(awg-router reconfigure → the server on the host brings it back)")
    # подсети клиентов всех трёх протоколов — в саму цель: проход их сюда ещё не ставил, а папка сервера AmneziaWG может быть уже
    # отложена. Без них записи соединений через выходы оставались на сервере (до 5 дней), и после возвращения в режим хоста ядро
    # отвечало сайтам на хвосты прежних соединений мимо выхода (Щ3.08)
    def known(f):
        try:
            return f()
        except (system.SysError, OSError, ValueError):       # папки протокола нет — нет и его клиентов
            return None
    t.awg_net, t.wg_net, t.socks_net = None if t.exists else _aside_net(t), known(wginput.subnet), known(socksbox.subnet)
    eng = Engine(Store())
    eng.target = t
    try:
        eng.teardown()
        routernet.clean_input(t)            # туннели выходов и ip rule, которые свежий Engine не знает
    except Exception as e:  # noqa: BLE001
        print(f"Could not take the panel's rules off the host: {_say(e)}")
        rc = 1
    for name in (system.HOLD_NAME, system.HOLD6_NAME):
        try:
            os.unlink(t.host_path(os.path.join(config.HOST_AWG_DIR, name.format(iface=iface))))
        except FileNotFoundError:
            pass
        except OSError as e:
            print(f"Could not remove the rules before the panel ({name.format(iface=iface)}): {e}")
    if system.awg_off_load().get("mode") == "host":
        system.awg_off_drop()               # выключатель — в настройках; запись о контейнере сделает панель режима контейнера
    return rc


def dns_moved() -> None:
    """Откат ниже 1.27.0 в режиме хоста: на DNS клиентов ответит программа прежней панели — соединения DNS, начатые прежним
    путём, прочь (Ч1б.03): клиент, который спрашивает с одного порта, шёл бы по ним и дальше. Режим контейнера — вместе со
    стражем входа (dismantle)."""
    from . import wginput
    try:
        t = system.HostTarget(config.AWG_IFACE or "awg0")
        routernet.flush_dns(t, [n for n in (system._client_net(t), wginput.subnet()) if n])
    except Exception as e:  # noqa: BLE001 — не мешает откату
        print(f"DNS connections of the clients keep their old way: {_say(e)}")


def _gone(remove, what: str, free: bool = False) -> bool:
    """Вход прочь; не убрался — причина словами, и откат дальше не идёт (free — режим хоста: идёт, его уберёт установщик)."""
    try:
        for line in remove():
            print(line)
        return True
    except FAILED as e:
        print(f"{what} can't be removed: {_say(e)}" + ("" if free else ". Nothing was rolled back"))
        return False


def main(argv=None) -> int:
    # обрыв SSH посреди переноса: установщик его переживает, а Compose пересылал сигнал сюда — перенос обрывался на
    # полпути, откат молча отменялся (проверка Ф, Ф2-04)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    ap = argparse.ArgumentParser()
    ap.add_argument("--free", action="store_true", help="the input runs as without the panel (host mode)")
    ap.add_argument("--host", action="store_true", help="host mode is left: the AmneziaWG server on the host stops")
    ap.add_argument("--start", metavar="NAME",
                    help="start a stopped AmneziaWG container behind the closed port (the panel's first guard opens it)")
    a = ap.parse_args(argv)
    if a.host:
        return leave_host()
    if a.start:
        # перенос сервера в свой контейнер не удался (установщик, move_app; этап 2.3, часть 5а): контейнер, поставленный не
        # панелью, — снова в работу, но за воротами без срока, как любой его запуск панелью (О1, У7, Х1-07): своим NAT он
        # вёл бы клиентов мимо маршрутизатора до прохода панели. Ворота снимает первый страж входа у панели 1.27.0, прежней
        # панели до 1.27.0 — уход «новая панель не запустилась» (dismantle)
        return 0 if start_input(a.start) is not None else 3
    from . import socksbox, wginput
    # откат в режиме хоста: вход SOCKS5 — раньше всего остального. Docker его не отдал — «ничего не откачено» и прежняя панель снова
    # работает, а к этому мигу служба WireGuard была уже убрана, свои порты сняты, и выключенный человеком AmneziaWG — снова включён, с
    # открытым портом: его панель назад не выключала (Я13а.09). Только когда от 1.27.0 есть хоть что-то в Docker: иначе его не спрашивать
    first = config.AWG_MODE == "host" and not a.free and routernet.present()
    if first and not _gone(socksbox.remove, f"The SOCKS5 input ({config.SOCKS_NAME})"):
        return 1
    if wginput.host_present():
        # режим хоста (этап 2.2, часть 3): служба WireGuard на хосте — первой, как вход WireGuard в режиме контейнера: прежняя
        # версия её не знает, и её клиенты шли бы NAT из её PostUp мимо выходов и лимитов (С17). Не убралась — отката нет
        try:
            for line in wginput.remove_host():
                print(line)
        except FAILED as e:
            print(f"The WireGuard server on the host ({system.WG_UNIT}) can't be removed: {_say(e)}. Nothing was rolled back")
            return 1
    if not a.free and system.awg_off_load().get("mode") == "host":
        # AmneziaWG на хосте выключен в панели (этап 2.3, часть 1б): прежняя версия выключателя не знает — его служба
        # снова включена (С17). Правила 1.27.0 до прежней панели держат его клиентов закрытыми — мимо ничего
        for line in system.awg_on_left():
            print(line)
        _awg_setting_on()
    if not a.free:
        dns_moved()
        rev_drop()
        # свои порты входящих адресов (этап 4) — в обоих режимах: прежняя версия о таблице не знает, а в режиме контейнера она вела бы на адрес,
        # который у входа сменится
        for line in inaddr.drop():
            print(line[:1].upper() + line[1:])
        if config.AWG_MODE == "host":
            # режим хоста: кабель входа SOCKS5, пересылка и NAT его подсети (часть 3в2) — и когда контейнера входа уже нет
            # (выше, с контейнером, — то же): прежняя версия их не знает
            for line in socksbox.host_down():
                print(line[:1].upper() + line[1:])
            # и дорога выходов SOCKS5 (этап 3.1, часть 3г): прежняя версия ведёт их своей программой и этого не знает
            from .engine import sox
            try:
                sox.leave_host(system.HostTarget(config.AWG_IFACE or "awg0"))
            except Exception as e:  # noqa: BLE001 — откату не мешает: остатки безвредны и уходят с перезагрузкой
                print(f"Could not take the rules of SOCKS5 exits off the host: {_say(e)}")
    if not routernet.present():
        print("No router of 1.27.0 here: nothing to move back")
        return 0
    # вход SOCKS5 (этап 2.4, часть 3в) и вход WireGuard — первыми, пока ничего не тронуто (этап 2.2, С17): прежняя версия их
    # не знает — клиенты WireGuard шли бы мимо выходов и лимитов (решение владельца 2026-12-04), а у входа SOCKS5 открытый
    # порт: программа принимала бы логины, а вошедшим без маршрутизатора идти некуда. Не убрался — отката нет: панель
    # запускается снова; режим хоста (--free) идёт дальше — установщик уберёт его сам (router_down)
    for remove, what in (*(() if first else ((socksbox.remove, f"The SOCKS5 input ({config.SOCKS_NAME})"),)),
                         (wginput.remove, f"The WireGuard server ({config.WG_NAME})")):
        if not _gone(remove, what, a.free) and not a.free:
            return 1
    # --free — и контейнер, который вела панель до перехода (его страж — прочь); и остановленный. Откат в режиме хоста —
    # никакой: сервер — служба хоста, а контейнер AmneziaWG рядом панель не ведёт. Сюда откат приводит вход SOCKS5 (он
    # контейнер и здесь), и чужой контейнер получал правила панели, запускался, если его остановил человек, или не пускал
    # откат вовсе (Ч3б.01)
    name = None if config.AWG_MODE == "host" and not a.free else system.find_amnezia_any()
    srv = None
    own = False
    off = system.awg_off_load() if not a.free else {}
    if off.get("mode") == "container" and off.get("name") == name:
        # выключен в панели (этап 2.3, часть 1б): прежняя версия выключателя не знает — откат включает его (С17): прежняя
        # политика перезапуска сейчас, запуск — ниже, как у любого остановленного входа (ворота, правила «до панели»).
        # Правки, ждавшие включения (часть 1г), — прочь: прежняя версия запустила бы его с новым портом, а Docker публикует
        # прежний
        line = system.awg_off_pending_back()
        if line:
            print(line)
        system.awg_policy_back()
        print(f"AmneziaWG container {name} was off in the panel: the rollback switches it on (the older version has no "
              "switch)")
    if name:
        own = routernet.input_dir(name) is not None          # свой: папка сервера на диске хоста
        try:
            srv = system._container_target(name)
        except system.SysError as e:
            if a.free:
                print(f"AmneziaWG container {name}: {_say(e)} — its guard file is removed, it is left as it is")
            else:
                print(f"AmneziaWG container {name}: {_say(e)} — the rollback starts it behind the closed port")
                srv = start_input(name)
                if srv is None and not own:
                    print("Nothing was rolled back. Start it (docker start " + name + ") or remove it, then run the same "
                          "command again")
                    return 1
    hold = None
    if not a.free and (srv is not None or (name and own)):
        from .engine import Engine
        from .engine.server import closed_ruleset, v6_ruleset
        from .store import Store
        store = Store()
        st = store.snapshot()
        if st["settings"].get("on_stop") != "restore":
            if srv is not None:
                eng = Engine(store)
                eng.target = srv
                try:
                    eng.clients = eng.srv.list_clients(srv)
                except Exception:  # noqa: BLE001 — личные правила клиентов — по конфигу сервера, без имён (как Л10.07)
                    eng.clients = eng.srv.list_clients(srv, names=False)
                hold = (eng.hold_ruleset(srv, st), v6_ruleset(srv.iface))
            elif name and own:
                # свой вход не поднялся: прежняя версия запустит или пересоздаст его сама — с закрытыми правилами «до
                # панели» его клиенты ждут прежнюю панель, а не идут своим NAT мимо выходов
                hold = (closed_ruleset("awg0"), v6_ruleset("awg0"))
                print(f"AmneziaWG container {name}: closed until the panel — the clients wait for it")
    for line in routernet.dismantle(name, srv, hold, strict=not a.free):
        print(line)
    if off.get("mode") == "container":
        system.awg_off_drop()
        _awg_setting_on()
    if a.free:
        # режим хоста: контейнер приложения панель больше не ведёт — стоящий только из-за её выключенного автозапуска
        # запускается, как запустил бы его Docker (этап 2.2, часть 2б). Откат — нет: правила ставит прежняя панель
        for line in system.start_app_left():
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
