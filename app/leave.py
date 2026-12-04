"""Возврат ниже 1.27.0 (откат) или в режим хоста: устройство 1.27.0 — маршрутизатор `awg-router-net`, сеть связи, страж
входа — снимается, всё снова в контейнере AmneziaWG.

    docker compose run --rm --no-deps -T awg-router python3 -m app.leave [--free]

Запускает установщик уходящей версии (1.27.0+) до exec старого, под замком автозапуска, когда панель уже остановлена:
иначе её проход заново создал бы маршрутизатор и стража. Без --free во вход сначала ставятся правила «до панели»
прежнего вида (выходы — блок, «Напрямую» — NAT самого контейнера), свой контейнер получает их файлом (его start.sh старой
версии ставит их до сервера); прежняя панель потом заменит их своими. --free — режим хоста: вход панель больше не ведёт,
он работает как без неё. Ничего от 1.27.0 нет — ничего не делает.
"""
from __future__ import annotations

import argparse
import sys

from . import routernet, system


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--free", action="store_true", help="the input runs as without the panel (host mode)")
    a = ap.parse_args(argv)
    if not routernet.present():
        print("No router of 1.27.0 here: nothing to move back")
        return 0
    # и в режиме хоста: контейнер, который вела панель до перехода (его страж — прочь)
    name = system.find_amnezia_container()
    srv = None
    if name:
        try:
            srv = system._container_target(name)
        except system.SysError as e:
            print(f"AmneziaWG container {name}: {e} — its guard file is removed, it is left as it is")
    hold = None
    if srv is not None and not a.free:
        from .engine import Engine
        from .engine.server import v6_ruleset
        from .store import Store
        store = Store()
        st = store.snapshot()
        if st["settings"].get("on_stop") != "restore":
            eng = Engine(store)
            eng.target = srv
            try:
                eng.clients = eng.srv.list_clients(srv)
            except Exception:  # noqa: BLE001 — личные правила клиентов — по конфигу сервера, без имён (как Л10.07)
                eng.clients = eng.srv.list_clients(srv, names=False)
            hold = (eng.hold_ruleset(srv, st), v6_ruleset(srv.iface))
    for line in routernet.dismantle(name, srv, hold):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
