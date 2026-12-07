"""Removes the panel's routing (nftables table, ip rules, tunnels) from the AWG server, and the server addresses
the panel added itself (and its Docker networks for them). In container mode (1.27.0) the router container with all
its rules and tunnels, its link network and the guard of the AmneziaWG container go; our own AmneziaWG container is
restarted, so it does its own NAT again.

Run while the panel is stopped:  docker compose run --rm awg-router python3 -m app.uninstall
The AmneziaWG server itself and its clients are left untouched. The panel's Let's Encrypt validation
file in nginx or Apache (webfront.py) is removed too.
"""
from __future__ import annotations

import signal
import sys

from . import awgserver, config, routernet, system, uitext, webfront
from .engine import Engine
from .i18n import msg_of
from .store import Store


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
    if config.AWG_MODE in ("auto", "container") and routernet.present():
        # режим контейнера 1.27.0: маршрутизатор с его правилами и выходами — прочь целиком, стража со входа — тоже. Не
        # через discover(): он создал бы маршрутизатор и связь заново, если их уже нет (повторное удаление). Остановленный
        # вход — тоже (Ф2-02): отключить от связи и убрать его файлы стража, но не запускать
        name = system.find_amnezia_any()
        srv = None
        if name:
            try:
                srv = system._container_target(name)
            except system.SysError as e:
                print(f"AmneziaWG container {name}: {uitext.text('en', msg_of(e))}")   # текст, не ключ (Х1-05)
        for line in routernet.dismantle(name, srv):
            print(line.capitalize())
        # контейнер приложения, который стоит только из-за выключенного панелью автозапуска (перезагрузка без панели), — как
        # запустил бы его Docker: панели больше не будет (этап 2.2, часть 2б)
        for line in system.start_app_left():
            print(line)
        # выключенный в панели AmneziaWG (этап 2.3, часть 1б) — снова включён: включать его в панели будет негде
        for line in system.awg_on_left():
            print(line)
        if srv is not None:
            disabled_note(srv)
        return 0
    # режим хоста (этап 2.2, часть 3): служба WireGuard на хосте работает только с панелью — прочь первой, раньше правил
    # панели (без них её клиенты шли бы NAT из её PostUp мимо выходов); ключи и клиенты остаются в папке сервера (или уходят
    # с папкой панели — вопрос установщика)
    from . import wginput
    try:
        for line in wginput.remove_host():
            print(line.capitalize())
    except Exception as e:  # noqa: BLE001
        # удаление идёт дальше — правила панели снимаются в любом случае (проверка Ц, Ц3-03); службу добирает установщик
        # (router_down → wg_host_down): не остановил и он (systemd отказал) — её интерфейс прочь, при загрузке она не
        # запускается, человеку — строка (Ц3-01)
        print(f"Could not remove the WireGuard server on the host: {uitext.text('en', msg_of(e))}")
    try:
        eng.target = system.discover()
    except Exception as e:  # noqa: BLE001
        print(f"AWG server not found, nothing to clean ({e})")
        return 0
    if not eng.target.exists:
        print("AWG server not found, nothing to clean")
        return 0
    eng.teardown()
    print(f"Routing rules removed from {eng.target.name}")
    for line in system.awg_on_left():       # выключенный в панели AmneziaWG — снова включён (этап 2.3, часть 1б)
        print(line)
    disabled_note(eng.target)
    return 0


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
