"""Возврат ниже 1.27.0 (откат) или в режим хоста: устройство 1.27.0 — маршрутизатор `awg-router-net`, сеть связи, страж
входа — снимается, всё снова в контейнере AmneziaWG.

    docker compose run --rm --no-deps -T awg-router python3 -m app.leave [--free]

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
import signal
import sys
import time
import urllib.parse

from . import config, routernet, system, uitext
from .i18n import msg_of

START_SECS = 20                 # сколько ждать, что запущенный откатом вход заработал


def _say(e: BaseException) -> str:
    """Причина для человека, по-английски (установщик говорит только по-английски): у ошибки с сообщением панели — его
    текст, а не ключ (str сообщения — для журнала: «sys.container_stopped name=…», проверка Х, Х1-05)."""
    return uitext.text("en", msg_of(e))


def start_input(name: str):
    """Остановленный вход — запустить под защитой: ворота порта (как любой запуск такого контейнера панелью; правила
    ставит dismantle, он же открывает ворота), свой start.sh 1.27.0 ставит стража из файла. → ContainerTarget или None
    (не поднялся: снова остановлен, ворота открыты)."""
    q = urllib.parse.quote(name)
    info = system.docker_get(f"/containers/{q}/json") or {}
    system.gate_close(system._udp_ports(info), forever=True)     # без срока: панель остановлена (Х1-07)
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
    except (system.SysError, OSError) as e:
        print(f"AmneziaWG container {name} is stopped and does not start: {_say(e)}")
        try:
            system.docker_api("POST", f"/containers/{q}/stop?t=3", timeout=30)   # как был: остановленным
        except (system.SysError, OSError):
            pass
        system.gate_open(always=True)
        return None


def _awg_setting_on() -> None:
    """Откат включил AmneziaWG — и выключатель в настройках: иначе снова вперёд на 1.27.0 выключил бы его заново, хотя
    после отката он работал (С17: «откат включает AmneziaWG»)."""
    try:
        from .store import Store
        Store().mutate(lambda st: st.setdefault("settings", {}).pop("awg_on", None))
    except Exception as e:  # noqa: BLE001
        print(f"Could not mark AmneziaWG as on in the panel's settings: {_say(e)}")


def main(argv=None) -> int:
    # обрыв SSH посреди переноса: установщик его переживает, а Compose пересылал сигнал сюда — перенос обрывался на
    # полпути, откат молча отменялся (проверка Ф, Ф2-04)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    ap = argparse.ArgumentParser()
    ap.add_argument("--free", action="store_true", help="the input runs as without the panel (host mode)")
    a = ap.parse_args(argv)
    from . import wginput
    if wginput.host_present():
        # режим хоста (этап 2.2, часть 3): служба WireGuard на хосте — первой, как вход WireGuard в режиме контейнера: прежняя
        # версия её не знает, и её клиенты шли бы NAT из её PostUp мимо выходов и лимитов (С17). Не убралась — отката нет
        try:
            for line in wginput.remove_host():
                print(line)
        except (system.SysError, OSError) as e:
            print(f"The WireGuard server on the host ({system.WG_UNIT}) can't be removed: {_say(e)}. Nothing was rolled back")
            return 1
    if not a.free and system.awg_off_load().get("mode") == "host":
        # AmneziaWG на хосте выключен в панели (этап 2.3, часть 1б): прежняя версия выключателя не знает — его служба
        # снова включена (С17). Правила 1.27.0 до прежней панели держат его клиентов закрытыми — мимо ничего
        for line in system.awg_on_left():
            print(line)
        _awg_setting_on()
    if not routernet.present():
        print("No router of 1.27.0 here: nothing to move back")
        return 0
    # вход WireGuard — первым, пока ничего не тронуто (этап 2.2, С17): прежняя версия его не знает, и его клиенты шли бы
    # мимо выходов и лимитов (решение владельца 2026-12-04). Не убрался — отката нет: панель запускается снова
    try:
        for line in wginput.remove():
            print(line)
    except (system.SysError, OSError) as e:
        if not a.free:
            print(f"The WireGuard server ({config.WG_NAME}) can't be removed: {_say(e)}. Nothing was rolled back")
            return 1
        print(f"The WireGuard server ({config.WG_NAME}) can't be removed: {_say(e)}")
    # и в режиме хоста: контейнер, который вела панель до перехода (его страж — прочь); и остановленный
    name = system.find_amnezia_any()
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
    for line in routernet.dismantle(name, srv, hold, wg_strict=not a.free):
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
