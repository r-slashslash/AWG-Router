"""Установщик, режим контейнера (1.27.0): сеть связи и контейнер-маршрутизатор (app/routernet.py), вход — к связи.

    docker compose run --rm --no-deps -T [-v <папка сервера>:/awgsrv] awg-router \
        python3 -m app.linkup [--refresh] [--input NAME] [--guard-dir /awgsrv]

--refresh — обновление: маршрутизатор на прежнем образе пересоздаётся из нового (его том с правилами «до панели»
остаётся). --input — контейнер AmneziaWG: к связи с постоянным адресом (созданный, ещё не запущенный — свой новый
контейнер — тоже: его start.sh сразу найдёт дорогу стража); его подсеть клиентов не займёт подсеть связи. --guard-dir —
папка конфига своего нового контейнера: файл стража до его первого запуска (иначе до первого прохода панели он шёл бы
своим NAT мимо маршрутизатора). Где ядро не умеет macvlan — связь потом кладёт панель (пара veth), здесь — только отметка;
start.sh тогда ставит закрытого стража: клиенты ждут панель.
Остальное — первый проход панели: правила маршрутизатора, адрес готовности, страж, ворота."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys

from . import awgserver, config, routernet, system, uitext
from .i18n import msg_of


def _subnet(text: str | None) -> str | None:
    try:
        net = awgserver.parse(text or "").network
        return str(net.network) if net else None
    except Exception:  # noqa: BLE001
        return None


def _c2c() -> bool:
    """«Клиенты видят друг друга» (state.json; новой установки ещё нет — по умолчанию новой установки: нет)."""
    try:
        with open(os.path.join(config.DATA_DIR, "state.json")) as f:
            return bool(((json.load(f) or {}).get("settings") or {}).get("client_to_client", True) is True)
    except (OSError, ValueError, AttributeError):
        return False


def _panel_dns() -> bool:
    """«DNS на сервере» включён (state.json панели; новой установки ещё нет — нет). Store здесь не создаётся: при новой
    установке он записал бы состояние раньше панели."""
    try:
        with open(os.path.join(config.DATA_DIR, "state.json")) as f:
            return bool(((json.load(f) or {}).get("settings") or {}).get("panel_dns"))
    except (OSError, ValueError, AttributeError):
        return False


def write_guard(folder: str, sub: str, lay: dict, iface: str = "awg0") -> None:
    """Файлы стража своего контейнера AmneziaWG — до его запуска (новый контейнер — установщик, выключенный — выключатель,
    system.awg_switch_on_container): start.sh ставит сразу настоящего, а не закрытого."""
    dns_to = lay["router"] if _panel_dns() else None
    for name, text in ((routernet.GUARD_NAME, routernet.guard_ruleset(iface, lay, sub, dns_to, c2c=_c2c())),
                       (routernet.GUARD6_NAME, routernet.guard6_ruleset(iface))):
        path = os.path.join(folder, name.format(iface=iface))
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(path + ".tmp", path)


def main(argv=None) -> int:
    signal.signal(signal.SIGHUP, signal.SIG_IGN)     # обрыв SSH не обрывает шаг на полпути (проверка Ф, Ф2-04)
    try:
        return link_up(argv)
    except system.SysError as e:
        # текст, а не ключ и не разбор ошибки: последнюю строку журнала печатает установщик (чужая сеть с именем связи, Я1б.14)
        print(uitext.text("en", msg_of(e)))
        return 1


def link_up(argv) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--input")
    ap.add_argument("--guard-dir")
    a = ap.parse_args(argv)
    conf = None
    if a.guard_dir:
        try:
            with open(os.path.join(a.guard_dir, "awg0.conf")) as f:
                conf = f.read()
        except OSError:
            conf = None
    elif a.input:
        try:
            srv = system._container_target(a.input)
            conf = srv.read_file(srv.conf_path)
        except system.SysError:
            conf = None                             # ещё не работает: подсеть — у панели
    sub = _subnet(conf)
    # и подсеть сервера WireGuard (обновление: она уже есть на диске) — связь не ложится на адреса его клиентов (Ц1-03)
    lay = routernet.ensure_link(busy=[n for n in (sub, system._wg_subnet()) if n])
    print(f"link: {lay['driver']} {lay['subnet']}")
    if a.refresh and routernet.router_refresh():
        print(f"router: {config.ROUTER_NAME} is made again from the new image")
    routernet.ensure_router(lay)
    print(f"router: {config.ROUTER_NAME} runs")
    if a.input and lay.get("driver") != "veth":
        routernet.connect(a.input, lay["awg"])
        print(f"input: {a.input} at {lay['awg']}")
    if a.guard_dir:
        if not sub:
            print("no client subnet in awg0.conf: the guard stays closed until the panel")
            return 1
        write_guard(a.guard_dir, sub, lay)
        print("guard: written next to the server's config")
    return 0


if __name__ == "__main__":
    sys.exit(main())
