"""Перенос сервера AmneziaWG из контейнера (раскладка AmneziaVPN) на хост — с теми же ключами, портом,
параметрами маскировки и клиентами, поэтому конфиги клиентов продолжают работать; и обратно — в свой контейнер панели.

Запускает install.sh в контейнере панели (`docker compose run`: pid host, privileged, сеть хоста), а сам
контейнер останавливает и переименовывает установщик — между `check` и `install`:

    python3 -m app.movehost check DIR [own]  # DIR — копия папки сервера: /opt/amnezia/awg контейнера (docker cp) или
                                             # папки сервера хоста (cp -a); own — в свой контейнер: сервер на хосте не мешает
    python3 -m app.movehost install DIR [--off]   # файлы на хост, awg-quick@awg0 включён и поднят (--off — выключен в панели)
    python3 -m app.movehost undo           # сервер на хосте не поднялся: выключить и убрать файлы
    python3 -m app.movehost own DIR OUT [--off]   # в папку своего контейнера панели (OUT — awg-server/data): сервер контейнера
                                                  # не панелью (этап 2.3, часть 5а) или сервер хоста (часть 6б, Н5)

Хуки PostUp/PostDown из контейнера не переносятся (там NAT делает start.sh): на хосте — NAT панели
(`awgserver.safe_hooks`), как у сервера, созданного панелью; в свой контейнер — ничего (NAT хоста там не нужен).
"""
from __future__ import annotations

import glob
import os
import re
import sys
import time

from . import awgconf, awgserver, config, system, uitext
from .i18n import msg_of

IFACE = "awg0"
UP_WAIT = 15            # секунд ждать интерфейс после `systemctl enable --now`


class MoveError(Exception):
    pass


def read_source(src: str) -> tuple[awgserver.ServerConf, str]:
    """Конфиг сервера и clientsTable из копии папки контейнера (awg0.conf, иначе первый *.conf)."""
    confs = sorted(glob.glob(os.path.join(src, "*.conf")), key=lambda p: (not p.endswith("/awg0.conf"), p))
    if not confs:
        raise MoveError(f"no AmneziaWG config (*.conf) in the container's {config.AWG_DIR}")
    with open(confs[0]) as f:
        sc = awgserver.parse(f.read())
    if not awgconf.KEY_RE.match(sc.get("PrivateKey") or "") or not sc.network:
        raise MoveError(f"{os.path.basename(confs[0])} has no private key or address")
    port = sc.get("ListenPort") or ""
    if not (port.isdigit() and 1 <= int(port) <= 65535):
        raise MoveError(f"{os.path.basename(confs[0])} has no listen port")
    table = os.path.join(src, "clientsTable")
    raw = None
    if os.path.exists(table):
        with open(table) as f:
            raw = f.read()
    rows = awgserver.parse_clients_table(raw)
    return sc, awgserver.render_clients_table(rows)


def host_target() -> system.HostTarget:
    return system.HostTarget(IFACE)


def pending_last(sc: awgserver.ServerConf, mode: str) -> awgserver.ServerConf | None:
    """«Последний рабочий» конфиг выключенного сервера, у которого порт, подсеть или маскировка ждут включения (запись
    выключателя режима mode); None — ничего не ждёт."""
    rec = system.awg_off_load()
    last = system.awg_off_last(rec) if rec.get("mode") == mode else None
    return last if last is not None and not sc.same_interface(last) else None


def check(src: str, own: bool = False) -> str:
    """Копия папки сервера годится для переноса. На хост (own=False) — только туда, где своего сервера ещё нет. В свой
    контейнер (own=True: перенос контейнера не панелью — часть 5а, сервер хоста — часть 6б) сервер на хосте не мешает: при
    переносе сервера хоста он и есть источник, а рядом с контейнером приложения он останавливается (часть 5а). Раньше
    перенос контейнера приложения с сервером на хосте здесь отказывал («already exists on the host»), и контейнер приложения
    оставался как был, хотя человек выбрал перенос."""
    sc, _ = read_source(src)
    if not own and host_target().exists:
        raise MoveError(f"{config.HOST_AWG_DIR}/{IFACE}.conf already exists on the host")
    return f"port={sc.get('ListenPort')} clients={len(sc.peers)}"


def install(src: str, off: bool = False) -> str:
    """Файлы на хост и запуск. Контейнер к этому моменту уже остановлен (порт свободен).

    off — AmneziaWG выключен в панели (этап 2.3, часть 5а; запись system.AWG_OFF о контейнере): на хосте он тоже выключен —
    выключатель действует в обоих режимах. Служба ставится, но не включается и не запускается (иначе его клиенты до первого
    прохода панели шли бы через правила «до панели» — «Напрямую» при выключенном сервере), запись — «режим хоста». Порт,
    подсеть и маскировка, сменённые выключенному и ждущие включения (часть 1г, «last»), переезжают тоже и ждут дальше
    (Ч2а6.04): раньше переход их молча сбрасывал — а новые конфиги уже розданы. «Последний рабочий» — с NAT хоста: у контейнера
    его нет, и неудачное включение, вернув такой конфиг, оставило бы сервер без NAT."""
    sc, table = read_source(src)
    t = host_target()
    if t.exists:
        raise MoveError(f"{config.HOST_AWG_DIR}/{IFACE}.conf already exists on the host")
    last = pending_last(sc, "container") if off else None
    awgserver.safe_hooks(sc, True)           # NAT панели вместо iptables из start.sh контейнера
    system.install_host_runtime(t)
    t.write_file(t.conf_path, sc.render())
    t.write_file(t.clients_table_path, table, 0o644)
    t.exists = True
    # правила «до панели» — до запуска службы: она ставит их сама, пока таблицы панели нет (write_hold)
    write_hold(t)
    if off:
        # выключен: служба стоит и при загрузке не встаёт; запись выключателя — о хосте (её читает и откат: С17 включает его)
        t.native(["systemctl", "disable", f"awg-quick@{IFACE}"], check=False, timeout=60)
        rec = {"mode": "host", "unit": f"awg-quick@{IFACE}", "at": time.time()}
        if last is not None:
            awgserver.safe_hooks(last, True)
            rec["last"] = last.render()
        system.awg_off_save(rec)
        return f"port={sc.get('ListenPort')} clients={len(sc.peers)} off"
    t.native(["systemctl", "enable", "--now", f"awg-quick@{IFACE}"], timeout=60)
    for _ in range(UP_WAIT):
        if t.is_up():
            break
        time.sleep(1)
    else:
        raise MoveError(f"awg-quick@{IFACE} started, but the {IFACE} interface did not come up "
                        f"(journalctl -u awg-quick@{IFACE})")
    port = int(sc.get("ListenPort"))
    system.open_firewall_udp(t, port)
    return f"port={port} clients={len(sc.peers)}"


def write_hold(t: system.HostTarget) -> str:
    """Правила «до панели» серверу на хосте — до его запуска: служба ставит их сама, пока таблицы панели нет
    (system.UNIT_TEXT). Те же, что пишет панель режима хоста (Engine._save_hold): выходы — в блок до первого прохода,
    «Напрямую» — как в правилах; IPv6 клиентов закрыт. Без них сервер после переноса «контейнер → хост» поднимался с NAT
    хоста и без правил, и до первого прохода панели режима хоста (секунды) клиенты шли мимо выходов прямо в интернет (этап
    2.3, часть 6в2, тестовый VPS: 9 с, ответы сайта за мёртвым выходом, имена — мимо «DNS на сервере»): с 1.27.0 в папке
    своего контейнера такого файла нет — он у маршрутизатора (routernet.ROUTER_HOLD), у контейнера приложения его не было
    никогда, а прежний файл своего контейнера (до 1.27.0) — правила другой цели и устаревшие, он не берётся.
    Правила не собрались (списки, настройки) — закрытые до панели (closed_ruleset): клиенты ждут её, а не идут мимо выходов.
    «Когда панель останавливают: Вернуть всё напрямую» — файлов нет: без панели всё напрямую, как у самой панели.
    → "rules" | "closed" | "restore"."""
    from .engine import Engine
    from .engine.server import closed_ruleset, v6_ruleset
    from .store import Store
    path = os.path.join(config.HOST_AWG_DIR, system.HOLD_NAME.format(iface=IFACE))
    path6 = os.path.join(config.HOST_AWG_DIR, system.HOLD6_NAME.format(iface=IFACE))
    try:
        store = Store()
        st = store.snapshot()
        if st["settings"].get("on_stop") == "restore":
            for p in (path, path6):
                try:
                    os.unlink(t.host_path(p))
                except FileNotFoundError:
                    pass
            # DNS клиентов без панели (этап 2.4, часть 2д): в конфигах с «DNS на сервере» — только адрес сервера, а программы
            # до первого прохода панели режима хоста нет — служба ставит перенаправление первому серверу DNS (system.UNIT_TEXT)
            from . import awgserver, dnsaway, users
            sc = awgserver.parse(t.read_file(t.conf_path) or "")
            text = dnsaway.ruleset([IFACE], [users.panel_dns_addr(sc)], dnsaway.server(st))
            if text:
                t.write_file(dnsaway.file_path(config.HOST_AWG_DIR, IFACE), text, 0o600)
            return "restore"
        eng = Engine(store)
        eng.target = t
        # сервер ещё не поднят: клиенты — с диска, без живых данных (их чтение только писало бы «No such device»)
        try:
            eng.clients = eng.srv.list_clients(t, live=False)
        except Exception:  # noqa: BLE001 — личные правила клиентов — по конфигу сервера, без имён (как app.leave)
            eng.clients = eng.srv.list_clients(t, names=False, live=False)
        text, how = eng.hold_ruleset(t, st), "rules"
    except Exception:  # noqa: BLE001 — не собрались: закрыто до панели, а не «ничего» (первый проход панели их сменит)
        text, how = closed_ruleset(IFACE), "closed"
    t.write_file(path, text, 0o600)
    t.write_file(path6, v6_ruleset(IFACE), 0o600)
    return how


# Команды серверного NAT, которые на новом месте ставит панель (или start.sh своего контейнера): пересылка, подмена адреса,
# порт самого сервера в INPUT. Остальное в Pre/Post-командах конфига — своё у человека (проброс порта на домашний компьютер)
_NAT_PART = re.compile(r"true|:|sysctl\s.*ip_forward.*|(\S*/)?ip6?tables\s.*(\s(FORWARD|INPUT)\s.*-j\s+ACCEPT|\sPOSTROUTING\s.*-j\s+MASQUERADE)")


def own_hooks(src: str) -> bool:
    """Есть ли в конфиге сервера свои команды человека: они никуда не переезжают (`awgserver.safe_hooks` — чужие команды с полными
    правами панель не выполняет), остаются в отложенном конфиге — и установщик это говорит (hooks_note; Ч6.30)."""
    sc, _ = read_source(src)
    return any(not _NAT_PART.fullmatch(part) for k, v in sc.iface if k in awgserver.HOOK_KEYS
               for part in awgserver._shell_parts(v))


def say_own_hooks(src: str) -> None:
    """Строка «own hooks» — раньше ответа модуля (ответ — последняя строка)."""
    if own_hooks(src):
        print("own hooks")


KEY_FILES = ("wireguard_server_private_key.key", "wireguard_server_public_key.key", "wireguard_psk.key")


def to_own(src: str, out: str, off: bool = False) -> str:
    """Сервер — в папку своего контейнера панели: контейнера, поставленного не панелью (этап 2.3, часть 5а; решение
    владельца 2026-12-05 «вариант а»), или сервер хоста при переходе «хост → контейнер» (часть 6б, Н5; ответ владельца
    2026-12-09 «В»). Тот же ключ, порт, маскировка, подсеть и клиенты (и отключённые — блоки `#awgr:disabled`), конфиги
    клиентов работают дальше. Конфиг — awg0.conf (у старого контейнера бывает wg0.conf: имя интерфейса клиентам не видно),
    команды PostUp/PostDown — прочь (NAT своего контейнера — его start.sh и страж; NAT хоста в контейнере не нужен, чужие
    команды от root не выполняем), SaveConfig — прочь, clientsTable — имена, файлы ключей — как были (общий PSK для новых
    клиентов; у сервера хоста их нет — новому клиенту свой). Файлы панели (awgr-*) не переносятся: свой контейнер получит свои.
    Права — как у initserver. Папка out — пустая (старое установщик отложил).

    off — AmneziaWG на хосте выключен в панели (запись system.AWG_OFF режима хоста): переезжает выключенным, вместе с портом,
    подсетью и маскировкой, которые ждут включения (Ч2а6.04; как при переносе на хост): «последний рабочий» несёт в новую запись
    установщик (awg_off_to_container). Порт контейнера тогда — «последнего рабочего» (port=…), а сменённый — словом new=…: то же
    состояние, что у своего контейнера, которому порт сменили выключенным, — новый порт Docker опубликует при включении
    (system.awg_switch_on_container), а не поднимется сервер — прежний у него на месте."""
    sc, table = read_source(src)
    last = pending_last(sc, "host") if off else None
    awgserver.safe_hooks(sc, False)
    if sc.get("SaveConfig"):
        sc.iface = [(k, v) for k, v in sc.iface if k != "SaveConfig"]
    files = [("awg0.conf", sc.render(), 0o600), ("clientsTable", table, 0o644)]
    for name in KEY_FILES:
        p = os.path.join(src, name)
        if os.path.isfile(p):
            with open(p) as f:
                files.append((name, f.read(), 0o644 if name.endswith("public_key.key") else 0o600))
    for name, text, mode in files:
        path = os.path.join(out, name)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path + ".tmp", mode)
        os.replace(path + ".tmp", path)
    new = f" new={sc.port}" if last is not None and last.port and last.port != sc.port else ""
    return f"port={last.port if new else sc.port} clients={len(sc.peers)}{new}"


def undo() -> None:
    """Откат неудачного install: служба выключена, файлы отложены с суффиксом — сервер на хосте «не найден»,
    и контейнер снова главный; правила «до панели» этого переноса — прочь (часть 6в2)."""
    t = host_target()
    try:
        system.unit_off(t.native, f"awg-quick@{IFACE}", IFACE, system._host_conf(t), quick="awg-quick")
    except Exception as e:  # noqa: BLE001 — возврат идёт дальше: контейнер снова главный
        print(f"awg-quick@{IFACE}: {uitext.text('en', msg_of(e))}")
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for p in (t.conf_path, t.clients_table_path):
        hp = t.host_path(p)
        if os.path.exists(hp):
            os.replace(hp, f"{hp}.failed-{stamp}")
    # правила «до панели» этого переноса (write_hold): файлы прочь, а таблицы, которые служба успела из них поставить, —
    # только свои (отметка HOLD_MARK): контейнер снова главный, правила панели — у его маршрутизатора, не на хосте
    for n in (system.HOLD_NAME, system.HOLD6_NAME):
        try:
            os.unlink(t.host_path(os.path.join(config.HOST_AWG_DIR, n.format(iface=IFACE))))
        except FileNotFoundError:
            pass
    from . import dnsaway, nftgen
    try:
        # «DNS без панели» этого переноса (с «Вернуть всё напрямую», этап 2.4, часть 2д): файл — и таблица, если служба
        # успела её поставить; без файла таблица не этого переноса — не трогать
        os.unlink(t.host_path(dnsaway.file_path(config.HOST_AWG_DIR, IFACE)))
        t.native(["nft", "delete", "table", "inet", dnsaway.TABLE], check=False, timeout=30)
    except FileNotFoundError:
        pass
    from .engine.server import V6_TABLE
    r = t.native(["nft", "list", "table", "ip", config.NFT_TABLE], check=False, timeout=30)
    if r.returncode == 0 and nftgen.HOLD_MARK in (r.stdout or ""):
        t.native(["nft", "delete", "table", "ip", config.NFT_TABLE], check=False, timeout=30)
        t.native(["nft", "delete", "table", "ip6", V6_TABLE], check=False, timeout=30)


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    try:
        if a[:1] == ["check"] and len(a) == 2:
            print(check(a[1]))
        elif a[:1] == ["check"] and len(a) == 3 and a[2] == "own":
            print(check(a[1], own=True))
        elif a[:1] == ["install"] and a[2:] in ([], ["--off"]) and len(a) > 1:
            say_own_hooks(a[1])
            print(install(a[1], off=len(a) == 3))
        elif a[:1] == ["own"] and a[3:] in ([], ["--off"]) and len(a) > 2:
            say_own_hooks(a[1])
            print(to_own(a[1], a[2], off=len(a) == 4))
        elif a == ["undo"]:
            undo()
        else:
            print("usage: python3 -m app.movehost check DIR [own] | install DIR [--off] | own DIR OUT [--off] | undo",
                  file=sys.stderr)
            return 2
    except (MoveError, system.SysError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
