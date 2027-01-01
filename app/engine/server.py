"""Сервер AWG: присмотр за интерфейсом и перезапуск, модуль ядра (переход на amneziawg-go, ручной выбор
движка), правила «до панели» рядом с конфигом сервера."""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import threading
import time

from .. import awgserver, config, hostnet, kernelmod, nftgen, protos, routernet, selfupdate, system
from ..i18n import Msg, msg_of
from .common import KERNEL_MIN, RUN_DIR, clock, link_kind, log

V6_TABLE = "awgr6"


def v6_ruleset(iface) -> str:
    """Таблица ip6 панели: IPv6 из интерфейса клиентов дальше не пересылается (см. Engine._sync_v6). iface — строка или
    список (режим хоста с сервером WireGuard: awg0 и awgw0 — одной таблицей: служба каждого ставит её из своего файла «до
    панели», и вторая не должна затереть строку первой)."""
    return (f"table ip6 {V6_TABLE}\nflush table ip6 {V6_TABLE}\ntable ip6 {V6_TABLE} {{\n"
            "\tchain forward {\n\t\ttype filter hook forward priority filter - 1; policy accept;\n"
            f'\t\tiifname {nftgen.ifm(iface)} reject with icmpv6 type admin-prohibited\n\t}}\n}}\n')

def closed_ruleset(iface) -> str:
    """Запасная таблица панели (Engine._close_forward): пересылка из интерфейса клиентов (всех — строка или список) — отказ."""
    return (f"table ip {config.NFT_TABLE}\ndelete table ip {config.NFT_TABLE}\ntable ip {config.NFT_TABLE} {{\n"
            "\tchain c_forward {\n\t\ttype filter hook forward priority filter; policy accept;\n"
            f'\t\tiifname {nftgen.ifm(iface)} reject with icmp type admin-prohibited\n\t}}\n}}\n')


SERVER_GRACE = 30        # с: столько интерфейса сервера в контейнере может не быть, прежде чем панель его поднимет
AWG_DOWN_SAY = 600       # с: контейнер AmneziaWG падает по кругу — сказать об этом не чаще
WG_HOST_RETRY = 60       # с: служба WireGuard на хосте не запустилась — следующая попытка не раньше
SOCKS_WAIT = 15          # с: столько ждать первого ответа только что запущенной программы входа SOCKS5 (_socks_wait)
SOCKS_MUTE = 25          # с: программа входа SOCKS5 молчит дольше (третий обычный проход) — событие
SEEN_STEP = 60           # с: «был подключён» пользователя SOCKS5 сдвигается не чаще («в сети» — 180 с)
PROBLEM_AFTER = 20       # с: сервер не работает дольше — шапка панели и бот говорят об этом (перезапуск — не мигает)
SERVER_PAUSES = (60, 120, 300, 600, 1800)   # паузы между попытками поднять сервер, если не помогает, с
KERNEL_GIVE_UP = 2       # столько перезапусков сервер не поднялся на модуле ядра — панель переводит его на amneziawg-go


class ServerMixin:
    """Сервер AWG и модуль ядра (часть Engine)."""

    # ------------------------------------------------------------- движок AWG
    def module_info(self) -> dict:
        """Модуль ядра на хосте: {"loaded", "version", "ok"} (ok — версия не меньше KERNEL_MIN)."""
        if config.DRY_RUN:
            # демо: выбор amneziawg-go вручную (switch_engine) «выгружает» модуль, как на настоящем сервере
            m = {"loaded": False, "version": None} if kernelmod.load().get("choice") == "go" else \
                {"loaded": True, "version": "3.1.20260812"}
        else:
            m = hostnet.awg_module()
            if m["loaded"] and not m["version"]:
                # у сборки без /sys/module/amneziawg/version версию знает modinfo хоста (не чаще раза в минуту)
                at, v = self._modinfo
                if time.time() - at > 60:
                    from .. import webfront
                    p = webfront.host_run(["modinfo", "-F", "version", "amneziawg"], timeout=10)
                    v = (p.stdout or "").strip() if p.returncode == 0 else ""
                    self._modinfo = (time.time(), v)
                m["version"] = v or None
        return {**m, "ok": m["loaded"] and hostnet.module_major(m["version"]) >= KERNEL_MIN}

    # ------------------------------------------------------------ reconcile
    def _watch_server(self, t: system.Target) -> bool:
        """Интерфейса сервера нет, а цель на месте — например, ядро завершило amneziawg-go при нехватке памяти:
        контейнер работает дальше без awg0, служба на хосте числится запущенной, клиенты отваливаются.
        Поднимаем перезапуском (контейнер — docker restart, хост — служба awg-quick). Контейнер — не сразу
        (SERVER_GRACE: при смене порта и S1–S4 интерфейс пропадает ненадолго), дальше с растущими паузами.

        Хост: порт сервера заняла другая программа — служба чаще всего не запускается вовсе, а amneziawg-go изредка поднимает
        интерфейс на случайном порту: шапка была зелёной, а VPN не было ни у кого, и когда порт освободился (Я6а.16). Поэтому
        «работает» — интерфейс **и** порт конфига. Порт занят — сказать об этом один раз, пробовать раз в минуту, а как
        освободился — сразу; модуль ядра ни при чём, его не отключать (Я6а.17)."""
        if config.DRY_RUN or system.awg_is_off(t) or \
                (t.kind == "host" and system.awg_off_load().get("mode") == "host"):
            # выключенный выключателем (и на хосте — включённый снова, пока его службу не запустил _awg_host_up после правил с
            # его интерфейсом): «интерфейс пропал» его не поднимает (С7)
            self.server_restart_at = None
            self._srv_up = True
            self._srv_down, self._srv_tries, self._srv_next, self._srv_held = None, 0, 0.0, None
            return False
        now = clock()
        t = system.server_of(t)         # режим контейнера (1.27.0): сервер — вход, а не маршрутизатор
        up = t.is_up()
        self._srv_up = up and (t.kind != "host" or bool(getattr(t, "own_port", lambda: True)()))
        if self._srv_up:
            self._srv_down, self._srv_tries, self._srv_next, self._srv_held = None, 0, 0.0, None
            self.server_restart_at = None
            return False
        first = self._srv_down is None
        if first:
            self._srv_down = now
        if t.kind == "host" and not self.applied_hash:
            # служба на хосте без правил не запускается (system.UNIT_TEXT, Я1б.04): сперва правила этого прохода, потом сервер —
            # следующим, сразу. Раньше первая попытка шла до них, вторая — через минуту
            if first:
                self.wake.set()
            return False
        # интерфейс есть, а порта конфига ещё нет — может быть, служба как раз запускается; о порте, занятом другой программой, уже
        # известно — ждать нечего: освободится — поднять сразу
        was = getattr(self, "_srv_held", None)
        grace = SERVER_GRACE if t.kind == "container" or (up and not was) else 0
        if now - self._srv_down < grace:
            return False
        held = self._port_held(t)
        self._srv_held = held
        if held or was:
            self._srv_tries = 0             # перезапуски при занятом порте — не вина модуля
        if held and held != was:
            self.event("error", Msg("ev.server_start_failed", error=Msg("srv.port_busy", port=held)))
        elif was and not held:
            self._srv_next = 0.0
        if now < self._srv_next:
            return False
        self._srv_tries += 1
        self._srv_next = now + SERVER_PAUSES[min(self._srv_tries, len(SERVER_PAUSES)) - 1]
        if not (up or held or was):
            self.event("warn", Msg("ev.server_iface_gone", iface=t.iface))
        if self._srv_tries > KERNEL_GIVE_UP and self.module_info()["loaded"] and not kernelmod.load().get("disabled"):
            self._drop_module()
        self.server_restart_at = now
        try:
            if t.kind == "host":
                t.native(["systemctl", "enable", f"awg-quick@{t.iface}"], check=False, timeout=30)
            t.restart()
        except Exception as e:  # noqa: BLE001
            log.warning("the AmneziaWG server: %s", e)
            if not held:
                self.event("error", Msg("ev.server_start_failed", error=msg_of(e)))
        # True: цель перезапущена — у контейнера новый PID, и этот проход работал бы со старым. Следующий —
        # сразу, а не через RECONCILE_INTERVAL: в новой сети контейнера ещё нет наших правил (_hold_rules)
        self.wake.set()
        return True

    @staticmethod
    def _port_held(t: system.Target) -> int | None:
        """Порт сервера на хосте, который слушает другая программа (спрашивать о лежащем сервере: свой порт он тогда не слушает). У
        контейнера порт держит сам Docker — None."""
        if t.kind != "host":
            return None
        try:
            port = awgserver.port_of(t.read_file(t.conf_path) or "")
        except (AttributeError, TypeError):         # цель без файлов (подделки тестов)
            return None
        return port if port in system.udp_held() else None

    # --------------------------------------------------- что не работает (решения Ч, Ч2б2.14)
    def servers_now(self, t: system.Target | None, st: dict) -> dict[str, str]:
        """Серверы протоколов и «DNS на сервере» — что о них знает проход, никого не спрашивая (программу SOCKS5 `/api/state`
        ждал бы до 2 с): on | off | hand (контейнер остановлен командой Docker) | down. Цели нет — пусто: о ней говорит
        target_error. Одна функция на шапку панели, вкладку «Сервер» и бота: до 1.27.0 сервер был один, и «цель есть, правила
        стоят» значило «работает» — с тремя шапка оставалась зелёной, когда включённый лежит."""
        if t is None or not t.exists:
            return {}
        get = lambda name: getattr(self, name, None)  # noqa: E731
        srv = {p: system.server_of(t, p) for p in protos.PROTOS}
        real = getattr(t, "kind", None) in ("router", "host")       # демо: серверов WireGuard и SOCKS5 нет
        out = {}
        for p in protos.PROTOS:
            s = srv[p]
            if not protos.is_on(st, p):
                out[p] = "off"
            elif p == "awg" and isinstance(s, system.AwgOff):
                out[p] = "hand" if s.hand else "down"
            elif p != "awg" and not real:
                out[p] = "on"
            else:
                tail = "" if p == "awg" else "_" + p
                shut = s is None or get("_guard_fail" + tail) == s.key       # страж не встал: вход закрыт
                shut = shut or get("_no_forward")         # пересылка пакетов на сервере выключена, и включить её нельзя (Я1б.05)
                bad = {"awg": get("_awg_fail") or get("_srv_up") is False,
                       "wg": get("_wg_fail") or get("_wg_down") is not None,
                       "socks": get("_socks_fail") or get("_socks_port_fail") or get("_socks_mute")}.get(p)
                out[p] = "down" if shut or bad else "on"
        dns = get("dns_state")
        if dns and dns.get("state") == "error":
            out["dns"] = "down"
        return out

    def note_servers(self, now: float | None = None) -> None:
        """После каждого прохода: что работает и с какого времени не работает (server_problem)."""
        now = time.monotonic() if now is None else now
        with self.lock:
            self.servers = self.servers_now(self.target, self.store.snapshot())
            was = getattr(self, "_down_since", {})
            self._down_since = {k: was.get(k, now) for k, v in self.servers.items() if v in ("down", "hand")}

    def server_problem(self, now: float | None = None) -> str | None:
        """Первое, что включено и не работает дольше PROBLEM_AFTER: awg | hand | wg | socks | dns. None — всё работает, ещё
        запускается или об этом говорит другое (цели нет — target_error)."""
        now = time.monotonic() if now is None else now
        servers, since = getattr(self, "servers", {}), getattr(self, "_down_since", {})
        for k in (*protos.PROTOS, "dns"):
            if servers.get(k) in ("down", "hand") and now - since.get(k, now) >= PROBLEM_AFTER:
                return "hand" if servers[k] == "hand" else k
        return None

    def server_states(self, now: float | None = None) -> dict[str, str]:
        """Каждый протокол для «Состояния» бота: on | off | hand | down. Лёг меньше PROBLEM_AFTER назад — ещё «on», как и у шапки
        (server_problem): перезапуск при сохранении — не поломка. Цели нет — пусто."""
        now = time.monotonic() if now is None else now
        servers, since = getattr(self, "servers", {}), getattr(self, "_down_since", {})
        return {p: "on" if servers[p] in ("down", "hand") and now - since.get(p, now) < PROBLEM_AFTER else servers[p]
                for p in protos.PROTOS if p in servers}

    def link_engine(self, proto: str) -> str | None:
        """Чем работает сервер VPN протокола: kernel — модуль ядра, go — amneziawg-go; None — не узнать. AmneziaWG — уже известно
        проходу (server_engine), WireGuard — по его интерфейсу, одной командой (спрашивает только экран бота)."""
        if proto == "awg":
            return self.server_engine
        srv = system.server_of(self.target, proto) if self.target else None
        if srv is None or config.DRY_RUN:
            return None
        try:
            p = srv.ns(["ip", "-d", "link", "show", srv.iface], check=False, timeout=5)
        except Exception as e:  # noqa: BLE001 — перезапускается прямо сейчас
            log.info("%s: the engine of the server: %s", proto, e)
            return None
        return link_kind(p.stdout) if p.returncode == 0 else None

    def all_servers_off(self) -> bool:
        """Выключены все протоколы — работать некому (каждая новая установка): не «Работает»."""
        servers = getattr(self, "servers", {})                     # пусто — цели ещё нет: не «выключены»
        return all(servers.get(p) == "off" for p in protos.PROTOS)

    def _drop_module(self) -> None:
        """Сервер не поднимается на модуле ядра уже KERNEL_GIVE_UP перезапусков: модуль загружен — awg-quick
        берёт его и не переходит на amneziawg-go сам, клиенты так и остались бы без связи. Панель запрещает и
        выгружает модуль (kernelmod.block), и следующий перезапуск поднимает сервер на amneziawg-go; выходы
        идут следом. Снова — кнопкой «Попробовать снова» (install.sh --install-kernel снимает запрет)."""
        self._stop_awg()                       # туннели выходов на модуле держат его
        try:
            err = kernelmod.block()
        except OSError as e:
            err = str(e)[:200]
        kernelmod.update(disabled={"at": time.time(), "error": err}, seen=None, lost=None)
        self.kernel_fallback = None
        if err:
            log.warning("kernel module is blocked but still loaded: %s", err)
            self.event("error", Msg("ev.kernel_disabled_reboot", n=self._srv_tries - 1))
        else:
            self.event("error", Msg("ev.kernel_disabled", n=self._srv_tries - 1))

    def switch_engine(self, choice: str) -> dict:
        """Ручной выбор движка в панели — один на весь сервер (выходы идут следом). → {"action": …}.

        go: модуль загружен — сервер останавливается, модуль запрещается и выгружается (kernelmod.block: иначе
        awg-quick снова взял бы его), сервер запускается на amneziawg-go. Модуль остаётся установленным.
        kernel: модуль уже загружен — перезапуск сервера (он сам возьмёт модуль); нет — установка
        (`install.sh --install-kernel`: снимает запрет и, если пакет уже стоит, просто загружает модуль)."""
        self.switching = True
        try:
            return self._switch_engine(choice)
        finally:
            self.switching = False

    def _switch_engine(self, choice: str) -> dict:
        if choice == "go":
            with self.lock:
                t = self.target
                if not t or not t.exists:
                    raise system.SysError(Msg("srv.no_server"))
                err = None
                off = isinstance(system.server_of(t), system.AwgOff)       # выключен (этап 2.3, часть 1б): и не запускать
                if self.module_info()["loaded"]:
                    self._stop_awg()                       # туннели выходов на модуле держат его
                    system.server_of(t).stop()                 # у выключенного — ничего (AwgOff.stop)
                    try:
                        err = None if config.DRY_RUN else kernelmod.block()
                    except OSError as e:
                        err = str(e)[:200]
                    finally:
                        if not off:
                            system.server_of(t).start()
                    self._settle = ("engine", clock())   # до первого удачного прохода — «Смена движка…»
                kernelmod.update(choice="go", seen=None, lost=None, disabled=None)
                self.kernel_fallback = None
                self._srv_down, self._srv_tries, self._srv_next, self._srv_held = None, 0, 0.0, None
                self.server_engine = None                  # перечитать после запуска
                self.event("info", Msg("ev.engine_go_reboot" if err else "ev.engine_go"))
            self.trigger()
            # выключенный не перезапускался — его и не называть «перезапускается» (Ч2а.01)
            return {"action": "saved" if off else "restarted", "reboot": bool(err)}
        if choice != "kernel":
            raise ValueError(choice)
        kernelmod.update(choice=None)
        m = self.module_info()
        if m["loaded"] and m["ok"]:
            if self.target is not None and isinstance(system.server_of(self.target), system.AwgOff):
                self.server_engine = None       # выключен: перезапускать нечего — выходы перейдут на модуль сами
                self.trigger()
                return {"action": "saved"}
            self.restart_server("engine")
            return {"action": "restarted"}
        kernelmod.start()
        return {"action": "install"}

    def _watch_module(self) -> None:
        """Модуль, на котором работал сервер, пропал (после обновления ядра не собрался или не загрузился):
        awg-quick сам поднял сервер на amneziawg-go, но об этом надо сказать — событие и Telegram, а в панели
        оповещение с кнопкой «Установить модуль». Версия модуля, на котором работал сервер, — в engine.json
        (`seen`): после перезагрузки сервера память панели пуста. Модуль снова загружен — отметки сняты."""
        if config.DRY_RUN:
            return
        m = self.module_info()
        ks = kernelmod.load()
        if m["loaded"]:
            patch = {}
            if m["ok"] and ks.get("disabled"):
                patch["disabled"] = None       # модуль поставили снова («Попробовать снова»)
            if ks.get("lost"):
                patch["lost"] = None
            seen = m["version"] or "?"
            if m["ok"] and self.server_engine == "kernel" and ks.get("seen") != seen:
                patch["seen"] = seen
                self.event("info", Msg("ev.kernel_on", version=seen))     # сервер перешёл на модуль (или новую версию)
            if patch:
                kernelmod.update(**patch)
            return
        if ks.get("seen") and self.server_engine == "go":
            kernelmod.update(seen=None, lost=time.time())
            self.event("warn", Msg("ev.kernel_gone", version=ks["seen"]))

    def _hold_rules(self, t: system.Target, st: dict) -> bool:
        """Новая цель (контейнер перезапустился, панель запустилась): в её сети ещё нет наших правил, и до
        конца прохода — а в нём запуск всех туннелей — клиенты шли бы напрямую, даже с резервом «Блокировать».
        Поэтому правила ставятся до запуска туннелей: выход, туннеля которого ещё нет, `nftgen.layout` ведёт в
        блок. `applied_hash` не меняется: обычное применение в конце прохода заменит эти правила настоящими."""
        if config.DRY_RUN:
            return True
        self._holding = threading.get_ident()     # resolve: туннелей ещё нет — включённый выход блок, не резерв (П17)
        try:
            path = os.path.join(RUN_DIR, "ruleset.nft")
            with open(path, "w") as f:
                # посредник запустится дальше в проходе: до этого сайты из правил по доменам — в блок, а не мимо (З2)
                f.write(self.build_ruleset(t, st, None, sni_wait=True))
            t.ns(["nft", "-f", path], timeout=60)
            return True
        except Exception as e:  # noqa: BLE001  — обычное применение в конце прохода скажет об ошибке само
            log.warning("rules before tunnels: %s", e)
            self._close_forward(t)
            return False
        finally:
            self._holding = None

    def _close_forward(self, t: system.Target) -> None:
        """Набор правил не встал, а таблицы панели в сети сервера нет (новая сеть: перезапуск контейнера, перезагрузка):
        без неё клиенты шли бы совсем без правил, мимо выходов и блоков. Ставится запасная таблица из одной строки —
        пересылка от клиентов закрыта (DNS и панель на самом сервере работают); следующий удачный набор её заменит
        (П14 полной проверки 1.25.0)."""
        if config.DRY_RUN:
            return
        try:
            if t.ns(["nft", "list", "chain", "ip", config.NFT_TABLE, "c_prerouting"], check=False).returncode == 0:
                return                  # прежний набор панели стоит — он и действует
            path = os.path.join(RUN_DIR, "ruleset-closed.nft")
            with open(path, "w") as f:
                f.write(closed_ruleset(system.client_ifaces(t) + system.closed_ifaces(t)))
            t.ns(["nft", "-f", path], timeout=30)
            log.warning("rules did not apply in a new network: forwarding of clients is closed until they do")
        except Exception as e:  # noqa: BLE001
            log.warning("closing forwarding: %s", e)

    def shut(self, nets: dict[str, str | None]) -> None:
        """Серверы этих протоколов сейчас получат других клиентов (восстановление копии: протокол → подсеть из неё), а правила с их
        адресами поставит только следующий проход. До него клиент с «Блокировать» или своим выходом шёл по «По умолчанию» — мимо
        (этап 3.2, часть 3г: пользователь SOCKS5 — 0,2–0,3 с). Поэтому сперва закрыть, потом менять; откроет проход своим набором —
        его нужно заставить (applied_hash). Клиенты остальных протоколов ничего не замечают. Не закрылось — ошибка: не начинать."""
        t = self.target
        if config.DRY_RUN or t is None or not nets:
            return
        if t.kind == "host":
            names = {"awg": t.iface, "wg": config.WG_IFACE, "socks": config.SOCKS_IFACE}
            who = [f'iifname "{names[p]}"' for p in nets]
        else:
            now = {p: v for p, how, v in system.client_groups(t) if how == "net"}
            ifs = nftgen.ifm(system.client_ifaces(t))
            who = [f"iifname {ifs} ip saddr {{ {', '.join(sorted(n))} }}" for p, net in nets.items() if (n := {now.get(p), net} - {None})]
        path = os.path.join(RUN_DIR, "shut.nft")
        with open(path, "w") as f:
            f.write(nftgen.shut_rules(who))
        r = t.ns(["nft", "-f", path], check=False, timeout=30)
        if r.returncode:
            if t.ns(["nft", "list", "chain", "ip", config.NFT_TABLE, "c_prerouting"], check=False).returncode == 0:
                raise system.SysError((r.stderr or r.stdout or "nft").strip()[-300:])
            self._close_forward(t)          # набора панели нет вовсе — закрыты все

    def _sync_v6(self, t: system.Target) -> None:
        """IPv6 клиентов закрыт (пересмотр Б8 глубокой проверки 1.23.0, Г3; владелец 2026-11-21). Правила панели — только
        для IPv4, а сервер «на хосте», поставленный сторонним скриптом, раздаёт клиентам IPv6 и выпускает его в интернет
        мимо выходов и блоков. Пересылка IPv6 из интерфейса клиентов — отказ (reject: приложение сразу берёт IPv4).
        Отдельная таблица и без ошибки прохода: в сети без IPv6 её может не быть, а правила IPv4 важнее."""
        if config.DRY_RUN:
            return
        names = system.client_ifaces(t) + system.closed_ifaces(t)   # режим хоста: и awgw0, включён он или нет
        key = (t.key, tuple(names))
        if getattr(self, "_v6_key", None) == key and t.ns(
                ["nft", "list", "table", "ip6", V6_TABLE], check=False).returncode == 0:
            return
        path = os.path.join(RUN_DIR, "ruleset6.nft")
        with open(path, "w") as f:
            f.write(v6_ruleset(names))
        p = t.ns(["nft", "-f", path], check=False)
        if p.returncode == 0:
            self._v6_key = key
        elif getattr(self, "_v6_key", None) != ("failed",) + key:
            self._v6_key = ("failed",) + key            # в журнал — один раз на цель
            log.info("IPv6 of clients: no ip6 table here: %s", (p.stderr or "").strip()[:200])

    # ------------------------------------------------------- маршрутизатор и страж входа (1.27.0, режим контейнера)
    def _router_routes(self, t: system.Target) -> list[tuple[str, str, int | None]]:
        """Маршруты маршрутизатора к подсетям клиентов: через постоянный адрес каждого входа в сети связи (AmneziaWG,
        WireGuard — этап 2.2) — и размер пакета, который войдёт в его туннель (Я1а.10). Без размера маршрутизатор отдавал в связь
        1500, а «пакет велик» отвечал уже вход — своей сетью Docker, мимо выхода, и сайт ответа не получал: большие пакеты звонка
        пропадали молча. Размер — с самого интерфейса входа; вход перезапускается — прежний; больше связи — не нужен (и вреден: на
        больший, чем у неё, ядро не дробит и не отвечает)."""
        had = self.__dict__.setdefault("_road_mtu", {})
        size = lambda x: int(x.read_file(f"/sys/class/net/{x.iface}/mtu"))  # noqa: E731
        for via, srv in ((t.link["awg"], t.server), (t.link["wg"], getattr(t, "wg", None))):
            with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
                had[via] = m if 576 <= (m := size(srv)) < size(t) else None
        return [(net, via, had.get(via)) for net, via in system.input_nets(t)]

    def _router_ready(self, t: system.Target) -> None:
        """После своих правил — маршруты к клиентам и адрес готовности маршрутизатора: вход отдаёт трафик клиентов только
        на него (routernet). Звать только после удачного применения правил панели в сети маршрутизатора."""
        if config.DRY_RUN or t.kind != "router":
            return
        lay = t.link
        want = self._router_routes(t)
        cmds = [f"route replace {net} via {via} dev {t.iface}" + (f" mtu lock {mtu}" if mtu else "") for net, via, mtu in want]
        # прежняя подсеть клиентов (сменили на «Сервере») — её маршрут во вход прочь: иначе адрес выхода или «Напрямую» в
        # этой частной сети уходил бы во вход до перезапуска маршрутизатора (проверка Ф, Ф1б-02). У каждого входа — свои.
        # Выключенный AmneziaWG (этап 2.3, часть 1б) — все маршруты через его адрес: его клиентов нет нигде (а не «не
        # прочиталась» — тогда его адреса в want нет, и маршрут к нынешним клиентам не трогается, Х1-01)
        off = [lay["awg"]] if system.awg_is_off(t) else []
        for via in dict.fromkeys([v for _, v, _ in want] + off):
            nets = {net for net, v, _ in want if v == via}
            try:
                # подсеть не прочиталась (вход как раз перезапускается) — её входа нет в want: «не знаю», а не «ни
                # одной» — маршрут к нынешним клиентам не трогать, прежний уберёт следующий проход (проверка Х, Х1-01)
                routes = json.loads(t.ns(["ip", "-j", "-4", "route", "show", "via", via], check=False).stdout or "[]")
                for r in routes:
                    dst = r.get("dst") or ""
                    if "/" in dst and dst not in nets:
                        cmds.append(f"route del {dst} via {via} dev {t.iface}")
            except (ValueError, TypeError, AttributeError):
                pass
        p = t.ns(["ip", "-j", "-4", "addr", "show", "dev", t.iface], check=False)
        fresh = routernet.iface_of(p.stdout, lay["ready"]) is None
        if fresh:
            cmds.append(f"addr add {lay['ready']}/{lay['prefix']} dev {t.iface}")
        path = os.path.join(RUN_DIR, "router-ip.batch")
        with open(path, "w") as f:
            f.write("\n".join(cmds) + "\n")
        t.ns(["ip", "-force", "-batch", path], check=False, timeout=30)
        if fresh:
            # входы могли помнить прежний адрес оборудования (маршрутизатор пересоздан, мост связи сделан заново): пусть
            # спросят заново — и вход WireGuard (этап 2.2)
            for srv in (t.server, getattr(t, "wg", None), getattr(t, "socks", None)):    # и вход SOCKS5 (этап 2.4)
                if srv is not None and not isinstance(srv, system.AwgOff):
                    srv.ns(["ip", "neigh", "flush", "to", lay["ready"]], check=False, timeout=10)
            log.info("router ready: %s on %s", lay["ready"], t.iface)

    def _router_new(self, t: system.Target) -> None:
        """Первый проход по новому маршрутизатору (перезапущен, пересоздан при обновлении), сразу после правил «до панели»
        и до туннелей: записи соединений клиентов без подмены адреса — прочь (routernet.flush_unnatted, Ф1-02). Какой
        маршрутизатор панель уже видела — на диске: перезапуск самой панели маршрутизатор не меняет, и записи туннелей
        выходов в нём трогать незачем."""
        if config.DRY_RUN or t.kind != "router":
            return
        seen = os.path.join(config.DATA_DIR, "router-seen")
        try:
            with open(seen) as f:
                if f.read().strip() == t.key:
                    return
        except OSError:
            pass
        if not t.client_net() and not system.awg_absent(t):
            return              # подсеть не прочиталась — не отмечать «виденным»: сброс сделает следующий проход (Х1-01)
        for n, _ in system.input_nets(t):
            routernet.flush_unnatted(t, n)          # и подсеть WireGuard (этап 2.2)
        try:
            with open(seen + ".tmp", "w") as f:
                f.write(t.key)
            os.replace(seen + ".tmp", seen)
        except OSError as e:
            log.warning("router-seen: %s", e)

    def _sync_outguard(self, t: system.Target) -> None:
        """Защита хоста (routernet.outguard_ruleset, Ф1-02): из мостов маршрутизатора наружу с адресом клиента — отказ.
        Каждый проход: таблица на месте и та же (подсеть клиентов, мосты маршрутизатора); нет — заново."""
        if config.DRY_RUN or t.kind != "router":
            return
        net = t.client_net()
        info = system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}
        bridges = routernet.bridges_of(info)
        if not bridges or not net and not (system.awg_absent(t) and system.input_nets(t)):
            return
        # подсети всех входов: адрес клиента WireGuard наружу мимо правил маршрутизатора — тоже никогда (этап 2.2)
        # и выключенного AmneziaWG (этап 2.3, часть 1б): его подсеть — с диска (net), запущенный руками — тоже не наружу
        nets = tuple(dict.fromkeys([n for n, _ in system.input_nets(t)] + ([net] if net else [])))
        key = (nets, tuple(bridges))
        if key == getattr(self, "_out_key", None) and routernet.outguard_present():
            return
        routernet.outguard_apply(list(nets), bridges)
        self._out_key = key
        log.info("host: clients' own addresses never leave %s", ", ".join(bridges))

    def _off_files(self, proto: str, t: system.Target, st: dict) -> None:
        """Новая установка (этап 2.5, часть 3в; владелец 2026-12-13 «делай как лучше»): протокол выключен **записью** (так его
        выключает новая установка — store.NEW_INSTALL, — или человек), а файлов его сервера нет — они делаются сразу, без
        контейнера и службы: ключ (у WireGuard), порт и подсеть видны и меняются на «Сервере» до включения, клиента можно
        добавить и выключенному (этап 3.2); включение — уже на них, порт ничего не слушает, пока выключен. «Записи нет» —
        ничего: у SOCKS5 это обновившиеся с 1.26.0, которые его не включали (их диск и порты — как были), у WireGuard без записи
        выключателя он включён. Файлы есть или сделаны — до включения больше не смотреть (папка установки — вопрос Docker)."""
        if protos.section(st, proto).get(protos.switch_key(proto)) is not False:
            return
        seen = self.__dict__.setdefault("_off_seen", set())
        if proto in seen:
            return
        from .. import socksbox, wginput
        mod = wginput if proto == "wg" else socksbox
        hd = mod.host_dir()
        if not hd:
            return
        if os.path.exists(mod._panel(hd, f"{config.WG_IFACE}.conf" if proto == "wg" else socksbox.CONF_NAME)):
            seen.add(proto)
            return
        awg_net = system.awg_place(t)
        try:
            if proto == "wg":
                sc, done = wginput.make_off(hd, awg_net, busy=lambda: self._wg_busy(t, st), avoid=lambda: self._wg_avoid(t))
            else:
                wg_net = wginput.target_subnet(t)
                sc, done = socksbox.make_off(hd, (wg_net or awg_net) if awg_net else None,
                                             busy=lambda: [awg_net, wg_net, *self._wg_busy(t, st)],
                                             avoid=lambda: self._socks_avoid(t, wg_net))
        except Exception as e:  # noqa: BLE001 — файлы не сделались: включение сделает их, как раньше
            if getattr(self, "_off_fail", None) != (proto, str(e)):
                self._off_fail = (proto, str(e))
                log.warning("%s: the files of the switched-off server: %s", protos.TITLE[proto], e)
            return
        if sc is None:
            return                                      # подсеть AmneziaWG не прочиталась — следующий проход
        seen.add(proto)
        if "created" in done:
            self.event("info", Msg("ev.wg_created" if proto == "wg" else "ev.socks_created", port=sc.port,
                                   net=str(sc.network.network) if sc.network else "?"))

    def _off_server(self, proto: str, t: system.Target) -> None:
        """Выключенный WireGuard или SOCKS5 — его файлы (t.off; этап 3.2, часть 4), как у выключенного AmneziaWG (system.AwgOff): его клиенты
        видны в списке, конфиг им выдаётся, их добавляют, правят и удаляют, срок и лимит их отключают — всё на диске, включённый сервер
        прочтёт. В правила, DNS, учёт и очереди они не попадают (Engine.led): подсети выключенного в правилах нет."""
        from .. import socksbox, wginput
        if not isinstance(getattr(t, "off", None), dict):
            return
        mod, known = wginput if proto == "wg" else socksbox, self.__dict__.setdefault("_off_hd", {})
        hd = known.get(proto) or mod.host_dir()         # папка установки — вопрос Docker: один раз, а не каждый проход
        if hd:
            known[proto] = hd
            if mod.read_conf(hd) is not None:
                t.off[proto] = mod.files(hd)

    def _on_server(self, proto: str, t: system.Target) -> None:
        """Протокол включён: файлов «выключенного» у цели больше нет — и там, где включили между проходами (users.update_wg)."""
        self.__dict__.setdefault("_off_seen", set()).discard(proto)
        if isinstance(getattr(t, "off", None), dict):
            t.off.pop(proto, None)

    def _sync_wg_input(self, t: system.Target, st: dict) -> None:
        """Вход WireGuard (этап 2.2, С21): его создаёт и ведёт панель — только когда маршрутизатор работает (этот проход
        его нашёл). Конфиг и файл стража — до контейнера, контейнер — к связи до запуска (wginput.ensure). Цель прохода
        получает работающий вход (t.wg), подсеть его клиентов из конфига на диске (t.wg_net) и его файлы на диске
        (t.wg_files): подсеть и список клиентов (users.list_clients) — оттуда и тогда, когда контейнер как раз перезапускается
        или Docker не ответил, — правила маршрутизатора от этого не пересобираются, личные политики клиентов WireGuard на месте
        (проверка Ц, Ц1-02). Перезапустила вход панель («интерфейс пропал») — t.wg в этом проходе нет: прежний процесс уже
        не тот, страж нового — следующим проходом (wake), без ложного «VPN закрыт». Сервер ещё не создан, а подсеть
        AmneziaWG не прочиталась — не создаётся (Ц1-01); подсети двух серверов пересеклись — он остановлен (_wg_clash). Выключатель (С7):
        выключен — контейнер остановлен и без автозапуска (wginput.stop; кто-то запустил его руками — следующий проход
        остановит снова, а до того его подсети нет в правилах маршрутизатора — ничего не проходит), присмотр «интерфейс
        пропал» его не трогает. Режим хоста — служба на хосте (_sync_wg_host, часть 3)."""
        if config.DRY_RUN:
            return
        if getattr(t, "kind", None) == "host":
            self._sync_wg_host(t, st)
            return
        if getattr(t, "kind", None) != "router":
            return
        from .. import wginput
        if not self.wg_on(st):
            t.wg, t.wg_net, t.wg_files = None, None, None
            self._wg_down = None
            try:
                if wginput.stop():
                    log.info("WireGuard input: off — %s is stopped and doesn't start by itself", config.WG_NAME)
                    self.event("info", Msg("ev.wg_off"))
                self._wg_fail = self.wg_off_fail = None
            except Exception as e:  # noqa: BLE001 — остановить не вышло: его подсети и так нет в правилах маршрутизатора
                self._wg_not_off(e)
            self._off_files("wg", t, st)            # новая установка: его файлы — сразу, без контейнера (часть 3в)
            self._off_server("wg", t)
            return
        self._on_server("wg", t)
        hd = wginput.host_dir()
        if self._wg_clash(t, t.client_net(), hd, wginput.stop):
            return
        try:
            srv, net, done = wginput.ensure(t.link, system.awg_place(t), lambda n: self._wg_guard_file(t, st, n),
                                            busy=lambda: self._wg_busy(t, st), avoid=lambda: self._wg_avoid(t),
                                            router_pid=t.pid, hd=hd)
        except Exception as e:  # noqa: BLE001 — вход WireGuard не встал: AmneziaWG работает дальше
            srv, net, done = None, wginput.subnet(hd), []
            if getattr(self, "_wg_fail", None) != str(e):
                self._wg_fail = str(e)
                log.warning("WireGuard input: %s", e)
                self.event("error", Msg("ev.wg_input_failed", error=system.why_down(e, (wginput.read_conf(hd) or awgserver.ServerConf()).port)))
        else:
            self._wg_fail = None
        if "waiting" in done:
            log.info("WireGuard input: the AmneziaWG subnet is not read in this pass — made by the next one")
        if "autostart" in done and not self._wg_unclashed():
            self.event("info", Msg("ev.wg_on"))         # был выключен — снова работает и поднимается сам (С7)
        if "created" in done:
            self.event("info", Msg("ev.wg_created", port=(wginput.read_conf(hd) or awgserver.ServerConf()).port,
                                   net=net or "?"))
        t.wg, t.wg_net = srv, net
        t.wg_files = wginput.files(hd) if net else None
        if srv is not None and self._watch_wg(srv):
            t.wg = None             # перезапущен панелью: прежний процесс уже не тот — его клиенты остаются в списке (с диска)

    # ------------------------------------------------------ вход SOCKS5 (этап 2.4, часть 3б; С23–С31)
    def _sync_socks_input(self, t: system.Target, st: dict) -> None:
        """Вход SOCKS5 (С23–С31): его создаёт и ведёт панель — в режиме контейнера только когда маршрутизатор работает (этап
        2.4, часть 3б), в режиме хоста — в своей сети с «кабелем» к хосту (часть 3в2: хост и есть маршрутизатор).
        Выключатель (С31): **без записи — выключен** (protos.DEFAULT_ON): обновление порт прокси не открывает; выключен —
        контейнер остановлен и без автозапуска (socksbox.stop: сначала политика «no», потом остановка), а с программой
        уходит и порт (сокетов панель себе не оставляет); в режиме хоста раньше этого — кабель, пересылка и NAT его подсети
        (_socks_host_off: остановка, которой Docker отказал, не оставляет пользователям дороги); кто-то запустил его руками
        — следующий проход остановит снова, а до того его подсети нет в правилах и порт ему никто не передаст. Включён —
        файл панели (нет — новый вход: подсеть после последнего входа, порт), файл стража и файл настроек программы — до
        контейнера (socksbox.ensure). Цель прохода получает работающий вход (t.socks), подсеть пользователей с диска
        (t.socks_net) и его файлы (t.socks_files) — список пользователей для правил оттуда при любом состоянии контейнера
        (урок Ц1-02); в режиме хоста — и адреса кабеля этого прохода (t.socks_lay; сам кабель кладёт _socks_host_up после
        правил). Подсеть пересеклась с подсетью другого входа — он остановлен (_socks_clash)."""
        t.socks, t.socks_net, t.socks_files = None, None, None
        if getattr(t, "kind", None) == "host":
            t.socks_lay = None
        self._socks_guarded = None
        self._socks_fresh = False
        if config.DRY_RUN or getattr(t, "kind", None) not in ("router", "host"):
            return
        from .. import socksbox, wginput
        from . import dns
        host = t.kind == "host"
        self._socks_fw_ok = False
        if not protos.is_on(st, "socks"):
            try:
                if (self._socks_host_off(t) if host else socksbox.stop()):
                    log.info("SOCKS5 input: off — %s is stopped, its port is closed", config.SOCKS_NAME)
                    self.event("info", Msg("ev.socks_off"))
                self._socks_fail = self._socks_port_fail = None     # включат снова, а порт всё ещё занят, — сказать снова
            except Exception as e:  # noqa: BLE001 — не остановился: его подсети нет в правилах, порта ему никто не даст
                self._socks_failed(e)
            self._socks_gone()
            self._socks_fw_off()
            self._off_files("socks", t, st)         # новая установка: его файл — сразу, без контейнера (часть 3в)
            self._off_server("socks", t)
            return
        self._on_server("socks", t)
        hd = socksbox.host_dir()
        if host:
            awg_net = system._client_net(system.server_of(t))
        else:
            awg_net = t.client_net()
        wg_net = wginput.target_subnet(t)
        if self._socks_clash(t, hd, awg_net, wg_net):
            self._socks_gone()
            self._socks_fw_off()
            return
        place = system.awg_place(t)
        quiet = False
        try:
            if host:
                sn = socksbox.subnet(hd) if hd else None
                lay = socksbox.pick_cable([awg_net, wg_net, sn, *self._wg_busy(t, st)])
                t.socks_lay = lay
            else:
                lay = t.link
            dns_to = lay["router"] if dns.pdns_on(st) else None
            srv, net, done = socksbox.ensure(
                lay, lambda n: routernet.socks_guard_ruleset(lay, n, dns_to),
                lambda sc: self._socks_program(t, st, hd, sc),
                (wg_net or place) if place else None,               # подсеть AmneziaWG не прочиталась — не создавать
                busy=lambda: [place, wg_net, *self._wg_busy(t, st)], avoid=lambda: self._socks_avoid(t, wg_net),
                router_pid=None if host else t.pid, hd=hd)
            self._socks_last = srv
        except Exception as e:  # noqa: BLE001 — вход SOCKS5 не встал: VPN работает дальше
            srv, net, done = None, socksbox.subnet(hd), []
            last = getattr(self, "_socks_last", None)
            if net and last is not None and os.path.isdir(f"/proc/{last.pid}"):
                srv = last          # прежний вход жив и пускает людей: проход идёт с ним, страж и порт сверяются и без Docker
            quiet = srv is not None or isinstance(e, (OSError, http.client.HTTPException))
            if srv is not None and isinstance(e, (ConnectionError, TimeoutError, FileNotFoundError, http.client.HTTPException)):
                # Docker не ответил (режим хоста: в режиме контейнера проход на этом кончился раньше, Ч6.11) — это не «SOCKS5 не
                # работает»
                log.info("SOCKS5 input: Docker doesn't answer (%s) — the input goes on as it is", e)
            else:
                self._socks_failed(e)
        else:
            self._socks_fail = None
        if "waiting" in done:
            log.info("SOCKS5 input: the AmneziaWG subnet is not read in this pass — made by the next one")
        if "created" in done:
            self.event("info", Msg("ev.socks_created", port=(socksbox.read_conf(hd) or awgserver.ServerConf()).port,
                                   net=net or "?"))
        if "autostart" in done:
            self.event("info", Msg("ev.socks_on"))
        t.socks, t.socks_net = srv, net
        t.socks_files = socksbox.files(hd) if net else None
        if host and not net:
            t.socks_lay = None
        if {"made", "started", "recreated"} & set(done):
            self._socks_prog_udp = set()    # программа только что запущена: портов у неё нет
        if net and srv is not None:
            self._socks_reserve(t, hd, wg_net, place is not None)
            self._socks_fw(st, hd)          # «Принимать подключения», первый слой — до того, как порт отдадут программе
        elif not quiet:
            self._socks_fw_off()            # вход не работает: порт открыт снаружи ни для кого — займёт его другой (Ч3б.05)
        if srv is not None and "conf" in done and not {"made", "started", "recreated"} & set(done):
            try:
                socksbox.control(hd, {"op": "reload"})      # новые пользователи и настройки — без перезапуска (часть 3)
            except (OSError, ValueError) as e:
                log.info("SOCKS5 input: reload: %s (it reads the file when it starts)", e)

    def _socks_host_off(self, t: system.Target) -> bool:
        """Режим хоста, вход SOCKS5 выключен (или пересёкся подсетью): сначала всё, что он ставил на хост (socksbox.host_down:
        кабель, пересылка и NAT его подсети), потом контейнер (socksbox.stop) — остановка, которой Docker отказал, не
        оставляет пользователям дороги. Хост проверяется по факту, но не каждый проход: когда кабель есть, когда этот запуск
        панели ставил пересылку (_socks_hooks_key) и один раз после запуска панели (её могли остановить посреди работы
        входа). → изменилось ли что-то."""
        from .. import socksbox
        done = []
        if os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}") or getattr(self, "_socks_hooks_key", None) or \
                not getattr(self, "_socks_host_checked", False):
            done = socksbox.host_down(t.native)
            self._socks_host_checked, self._socks_hooks_key = True, None
            for line in done:
                log.info("SOCKS5 input: %s", line)
        return socksbox.stop() or bool(done)

    def _socks_gone(self) -> None:
        """Входа больше нет (выключен, остановлен пересечением подсетей): что помнили о его программе — забыть."""
        self._socks_last = self._socks_mute = self._socks_spare = None
        self._socks_prog_ports, self._socks_prog_udp = set(), set()

    def _socks_failed(self, e: Exception) -> None:
        if getattr(self, "_socks_fail", None) != str(e):
            self._socks_fail = str(e)
            log.warning("SOCKS5 input: %s", e)
            self.event("error", Msg("ev.socks_input_failed", error=msg_of(e)))

    def _socks_reserve(self, t: system.Target, hd: str, wg_net, known: bool) -> None:
        """Запасные порты UDP прокси (Ш2.01; второму и следующим логинам с одного адреса) — какие из следующих за его портом
        брать: self._socks_spare = (порт прокси, когда решено, какие можно, какие берём). Мимо портов серверов VPN и панели — и
        стоящих сейчас: сервер, который запускается, должен найти свой порт свободным; конфиг AmneziaWG не прочитался (known) — новых
        не брать. Занятые другой программой — без них. Решается заново раз в HOST_NAT_EVERY, при смене порта и когда программа
        своих не держит (только что запущена): тогда же недостающие и передаются (_socks_fresh). Панель только что запущена —
        сначала спросить программу, что у неё есть: «занят» — это и её собственный порт."""
        from .. import socksbox
        from . import HOST_NAT_EVERY
        port, now = (socksbox.read_conf(hd) or awgserver.ServerConf()).port, time.monotonic()
        mine = getattr(self, "_socks_prog_udp", None)
        if mine is None:
            try:
                mine = set(self._socks_heard(socksbox.control(hd, {"op": "stats"}, timeout=2))["udp"])
            except (OSError, ValueError):
                mine = set()
        res = getattr(self, "_socks_spare", None)
        if res and res[0] == port and now < res[1] + HOST_NAT_EVERY and set(res[3]) <= mine:
            return
        want = socksbox.reserve(port, self._socks_avoid(t, wg_net)) if port else []
        self._socks_spare = (port, now if known else now - HOST_NAT_EVERY, want,
                             tuple(p for p in want if p in mine or known and socksbox.udp_free(p)))
        self._socks_fresh = True

    def _socks_extra(self, port: int) -> tuple[int, ...]:
        """Запасные порты UDP этого порта прокси, решённые _socks_reserve."""
        res = getattr(self, "_socks_spare", None)
        return res[3] if res and res[0] == port else ()

    def _socks_fw(self, st: dict, hd: str) -> None:
        """Первый слой «Принимать подключения» (С27; этап 2.4, часть 4) — файрвол порта на хосте (socksbox.fw_sync: таблица
        inet awgr_sport и правила INPUT с пометкой). По факту: таблица — каждый проход (её стирает и сброс всех правил),
        правила INPUT — когда порт или галочки сменились и раз в HOST_NAT_EVERY (как PostUp серверов на хосте). Порт
        программе передаётся только при стоящем файрволе (_socks_fw_ok, _sync_socks_port): одна «Из локальной сети» не
        открывает порт наружу ни на миг. Не встал — сказано один раз (событие, Telegram). Порт держит другая программа — правил
        для него нет (решения Ч, Ч3б.05: правило «порт всем» открывало её интернету мимо ufw), освободится — следующий
        проход. Отказ самого правила INPUT — событие, а порт отдаётся (Ч3б.04: без файрвола на сервере он открыт и так)."""
        from .. import socksbox
        sc = socksbox.read_conf(hd)
        port = sc.port if sc else 0
        if not port:
            return
        self._socks_acc = acc = protos.socks_accept(st)
        stood = getattr(self, "_socks_fw_key", None)
        if stood is None or stood[0] != port:
            who, busy = self._socks_holder(hd, port)
            if who == "other":
                self._socks_port_taken(port, busy)
                return
            if who == "?" and stood is None:
                log.info("SOCKS5 input: port %s is held and the program doesn't answer yet — its firewall waits", port)
                return                  # правила прежнего запуска панели, если есть, остаются как стоят
        self._socks_fw_ok = self._socks_fw_put(port, acc, self._socks_extra(port))

    def _socks_fw_put(self, port: int, acc: dict, extra: tuple) -> bool:
        """Файрвол порта прокси и его запасных (extra) — таким, как нужно; стоит и недавно проверен — ничего. → стоит ли."""
        from .. import socksbox
        from . import HOST_NAT_EVERY
        # порты, которые программа ещё слушает (её stats прошлого прохода): сменили порт — прежний под той же таблицей, пока
        # программа его не отпустит (новый ей передаёт _sync_socks_port уже после файрвола; Н16); так же прежние запасные
        also = tuple(sorted(p for p in getattr(self, "_socks_prog_ports", ()) if p != port))
        old = tuple(sorted(p for p in getattr(self, "_socks_prog_udp", None) or () if p != port and p not in (*also, *extra)))
        key = (port, acc["internet"], acc["local"], also, extra, old)
        stood, now = getattr(self, "_socks_fw_key", None), clock()
        try:
            if key == stood and now < getattr(self, "_socks_fw_at", 0) and socksbox.fw_nft_ok(port, acc):
                return True
            more = {"also": also, "udp": extra, "old_udp": old}
            done = socksbox.fw_sync(port, acc, **{k: v for k, v in more.items() if v})
        except Exception as e:  # noqa: BLE001 — файрвол не встал: порт программе не передаётся (второй слой и так не пустил
            # бы, но порт был бы виден снаружи). Что успело встать, выключатель уберёт по пометке (_socks_fw_checked)
            self._socks_fw_key, self._socks_fw_checked = None, False
            self._socks_fw_said(port, str(e), msg_of(e))
            return False
        if key != stood or len(done) > 1:
            for line in done:
                log.info("SOCKS5 input: %s", line)
        bad = next((x[len(socksbox.FW_FAILED):] for x in done if x.startswith(socksbox.FW_FAILED)), None)
        self._socks_fw_key, self._socks_fw_at = key, now + HOST_NAT_EVERY
        self._socks_fw_said(port, bad, bad)
        return True

    def _socks_fw_said(self, port: int, why: str | None, error) -> None:
        """Файрвол порта не встал — событие один раз на причину; встал (why — None) — следующая неудача снова вслух."""
        if why and getattr(self, "_socks_fw_fail", None) != why:
            log.warning("SOCKS5 input: its port's firewall: %s", why)
            self.event("error", Msg("ev.socks_fw_failed", port=port, error=error))
        self._socks_fw_fail = why

    def _socks_holder(self, hd: str, port: int) -> tuple[str, OSError | None]:
        """Кто держит порт входа: "free" — никто, "ours" — программа входа (после перезапуска панели порт уже у неё), "other" —
        другая программа, "?" — занят, а программа входа не отвечает (может быть, держит она сама). Её запасной порт UDP — не
        «занят»: он и станет портом прокси, а TCP того же номера бывает чужим."""
        from .. import socksbox
        if port in getattr(self, "_socks_prog_ports", ()):
            return "ours", None
        busy = socksbox.port_busy(port)
        if not isinstance(busy, socksbox.PortBusy):
            return "free", None
        try:
            got = self._socks_heard(socksbox.control(hd, {"op": "stats"}, timeout=2))
        except (OSError, ValueError):
            return "?", busy
        if port in got["tcp"]:
            return "ours", busy
        return ("free" if port in got["udp"] and socksbox.port_busy(port, got["udp"]) is None else "other"), busy

    def _socks_heard(self, got) -> dict:
        """stats программы входа: какие порты она слушает сейчас — запомнить. → {"tcp": […], "udp": […], …}."""
        got = got if isinstance(got, dict) else {}
        got = dict(got, tcp=[int(p) for p in got.get("tcp") or []], udp=[int(p) for p in got.get("udp") or []])
        self._socks_prog_ports, self._socks_prog_udp = set(got["tcp"]), set(got["udp"])
        return got

    def _socks_port_taken(self, port: int, e: OSError) -> None:
        """Порт входа держит другая программа: правила «порт всем» для неё нет (Ч3б.05), сказать один раз. Программа входа ещё
        слушает прежний (порт сменили, а новый заняли раньше нас; Ш2.09) — файрвол остаётся на нём и его запасных: прежний при одной «Из локальной
        сети» не становится виден из интернета, а при обеих галочках работает дальше, пока не выберут другой."""
        self._socks_fw_ok = False
        self._socks_prog_ports = old = set(getattr(self, "_socks_prog_ports", ())) - {port}
        if old:
            from .. import socksinput
            held = getattr(self, "_socks_prog_udp", None) or set()
            self._socks_fw_put(min(old), self._socks_acc, tuple(p for p in socksinput.extra_ports(min(old)) if p in held))
        else:
            self._socks_fw_off()
        self._socks_port_said(port, e)

    def _socks_port_said(self, port: int, e: Exception) -> None:
        if getattr(self, "_socks_port_fail", None) != (port, str(e)):
            self._socks_port_fail = (port, str(e))
            log.warning("SOCKS5 input: port %s: %s", port, e)
            self.event("error", Msg("ev.socks_port_failed", port=port, error=str(e)))

    def _socks_fw_off(self) -> None:
        """Вход выключен (или остановлен пересечением подсетей): файрвол его порта прочь — правила INPUT (порт без программы
        ни к чему держать открытым: его займёт другая программа) и таблица. Не каждый проход: когда этот запуск панели
        его ставил, и один раз после запуска (её могли остановить при включённом входе)."""
        if getattr(self, "_socks_fw_key", None) is None and getattr(self, "_socks_fw_checked", False):
            return
        from .. import socksbox
        for line in socksbox.fw_drop():
            log.info("SOCKS5 input: %s", line)
        self._socks_fw_key, self._socks_fw_checked = None, True

    def _socks_program(self, t: system.Target, st: dict, hd: str, sc) -> dict:
        """Файл настроек программы входа (socksbox.program_config): серверы DNS — socksbox.dns_for; «Принимать подключения»
        (С27) — protos.socks_accept (без записи — обе галочки); адреса самого сервера; его публичные адреса — входящие адреса
        SOCKS5 (Н19, часть 5в2: ответ на UDP ASSOCIATE клиенту из интернета за NAT облака)."""
        from .. import socksbox
        return socksbox.program_config(hd, sc, socksbox.dns_for(st, self._socks_lay(t)), protos.socks_accept(st),
                                       socksbox.own_addrs(), public=socksbox.public_addrs(self._socks_hosts(st)))

    def _socks_hosts(self, st: dict) -> list[str]:
        """Входящие адреса SOCKS5, к которым подключаются пользователи (Н19): выбранный у протокола — первым (его даёт ссылка
        tg://socks), потом остальные адреса его списка (свой адрес пользователя — один из них)."""
        out = []
        for h in (self.srv.client_host(st, None, "socks"), *self.srv.host_choices(st, "socks")):
            if h and h not in out:
                out.append(h)
        return out

    @staticmethod
    def _socks_lay(t: system.Target) -> dict | None:
        """Адреса связи входа SOCKS5: режим контейнера — связь маршрутизатора (t.link), режим хоста — его «кабель» к хосту
        этого прохода (t.socks_lay, часть 3в2). Адрес "router" — где DNS на сервере, "ready" — следующий шаг стража,
        "socks" — адрес самого входа."""
        if getattr(t, "kind", None) == "host":
            return getattr(t, "socks_lay", None)
        return getattr(t, "link", None)

    def _socks_avoid(self, t: system.Target, wg_net) -> list[int]:
        """Порты, которые вход SOCKS5 не берёт: порты AmneziaWG и панели (как у WireGuard) и порт WireGuard."""
        from .. import wginput
        out = self._wg_avoid(t)
        try:
            out.append((wginput.read_conf() or awgserver.ServerConf()).port)
        except Exception:  # noqa: BLE001
            pass
        return out

    def _socks_clash(self, t: system.Target, hd: str | None, awg_net, wg_net) -> bool:
        """Подсеть пользователей SOCKS5 пересеклась с подсетью клиентов VPN (ручная правка файла, копия — всё, что обошло
        одну проверку при создании и сохранении, wginput.clash): протокол клиента в маршрутизаторе — подсеть, и одинаковые
        подсети увели бы ответы не тому входу. Вход SOCKS5 тогда остановлен (VPN важнее), его подсети нет в правилах; ошибка
        — один раз на пару подсетей, и в Telegram. → пересеклись ли."""
        from .. import socksbox, wginput
        sn = socksbox.subnet(hd) if hd else None
        other = next((n for n in (awg_net, wg_net) if sn and n and wginput.clash(sn, n)), None)
        if other is None:
            self._socks_clashed = None
            return False
        try:
            if t.kind == "host":
                self._socks_host_off(t)         # режим хоста: и кабель, и пересылка его подсети (часть 3в2)
            else:
                socksbox.stop()
        except Exception as e:  # noqa: BLE001 — не остановился: его подсети и так нет в правилах
            log.warning("SOCKS5 input: can't stop it: %s", e)
        if getattr(self, "_socks_clashed", None) != (sn, other):
            self._socks_clashed = (sn, other)
            log.warning("SOCKS5 input: its subnet %s overlaps %s — stopped", sn, other)
            self.event("error", Msg("ev.socks_input_failed", error=Msg("sys.socks_subnet_clash", socks=sn, net=other)))
        return True

    def _guard_socks(self, t: system.Target, st: dict, srv: system.Target) -> None:
        """Страж входа SOCKS5 (С26; routernet.socks_guard_ruleset): исходящее с адресов пользователей — только в связь на
        адрес готовности (режим хоста — только в кабель к адресу хоста, часть 3в2), остальное из входа — нет; адреса
        пользователей — маршрут local. Файл стража — для следующего
        запуска контейнера (socksstart: без него программа не стартует), живой — сразу. Каждый проход сверяется с ключом и
        **по факту** (_socks_guard_gone: таблица, правило, маршрут, маршрут local, файл — их стирают и по одной). Не встал —
        закрытый страж и вслух (как у других входов). Порт программе — только когда страж стоит со связью (_socks_guarded)."""
        from .. import socksbox
        from .dns import pdns_on
        lay, subnet = self._socks_lay(t), getattr(t, "socks_net", None)
        if not subnet or not lay:
            self._socks_closed(srv, Msg("srv.no_address"))
            return
        me = lay["socks"]
        dns_to = lay["router"] if pdns_on(st) else None     # режим контейнера — то же, что guard_dns
        file_text = routernet.socks_guard_ruleset(lay, subnet, dns_to)
        p = srv.ns(["ip", "-j", "-4", "addr"], check=False)
        lin, idx = routernet.link_of(p.stdout, me)
        key = (srv.key, file_text, lin, idx)
        if key == getattr(self, "_guard_key_socks", None):
            gone = self._socks_guard_gone(srv, lin, subnet, lay, file_text)
            if not gone:
                self._socks_guarded = srv.key if lin else None
                return
            log.warning("guard of %s: %s is gone — it is put again", srv.name, gone)
        live = routernet.socks_guard_ruleset(lay, subnet, dns_to, link=lin or "awgr-nolink")
        try:
            socksbox.write_guard(srv.hd, file_text)
            path = os.path.join(RUN_DIR, "guard-socks.nft")
            with open(path, "w") as f:
                f.write(live)
            srv.ns(["nft", "-f", path], timeout=30)
            batch = os.path.join(RUN_DIR, "guard-ip-socks.batch")
            with open(batch, "w") as f:
                f.write("\n".join(routernet.socks_guard_routes(lay, subnet, lin) if lin else
                                  [f"route replace local {subnet} dev lo table local"]) + "\n")
            srv.ns(["ip", "-force", "-batch", batch], check=False, timeout=30)
            if lin:
                srv.ns(["ip", "neigh", "flush", "dev", lin], check=False, timeout=10)
        except Exception as e:  # noqa: BLE001 — страж не встал: закрытый, порт программе не передаётся
            log.warning("guard of %s: %s", srv.name, e)
            self._socks_closed(srv, msg_of(e))
            return
        new_input = (getattr(self, "_guard_key_socks", None) or (None,))[0] != srv.key
        self._guard_key_socks, self._guard_fail_socks = key, None
        self._socks_guarded = srv.key if lin else None
        if new_input:
            t.ns(["ip", "neigh", "flush", "to", me], check=False, timeout=10)
        routernet.flush_dns(srv, [subnet])              # как у других входов: «DNS на сервере» переключили (Ч1б.03)

    def _socks_closed(self, srv: system.Target, why) -> None:
        """Страж входа SOCKS5 не встал: закрытый (из входа — ничего) и вслух один раз; порт программе не передаётся."""
        self._socks_guarded = None
        self._guard_key_socks = None
        if self._input_gone(srv, "socks"):
            return
        try:
            if srv.ns(["nft", "list", "table", "inet", routernet.SOCKS_GUARD_TABLE], check=False).returncode != 0:
                srv.ns(["nft", "-f", "-"], input=routernet.socks_closed_ruleset(), timeout=30)
        except Exception as e:  # noqa: BLE001
            log.warning("input %s: could not close it: %s", srv.name, e)
        self._guard_said(srv, why, "socks")

    @staticmethod
    def _socks_guard_gone(srv: system.Target, lin: str | None, subnet: str, lay: dict, file_text: str) -> str | None:
        """Что из стража входа SOCKS5 пропало (урок «частичный сброс»): таблица (и настоящая ли — Щ4.08: закрытого ставит и
        socksstart), файл стража, маршрут local пользователей, правило и дорога на адрес готовности. Всё на месте — None."""
        from .. import socksbox
        way = routernet.guard_way(srv, lin or "", lay["ready"], "inet", routernet.SOCKS_GUARD_TABLE)
        if way is None:
            return "the guard table"
        if lin and not way:
            return "the way to the router (the guard is a closed one)"
        try:
            with open(socksbox.guard_path(srv.hd), encoding="utf-8") as f:
                if f.read() != file_text:
                    return "the guard file"
        except OSError:
            return "the guard file"
        def rows(cmd):
            try:
                v = json.loads(srv.ns(cmd, check=False).stdout or "[]")
                return v if isinstance(v, list) else []
            except (ValueError, TypeError, AttributeError):
                return []
        if not any(r.get("dst") == subnet and r.get("type") == "local"
                   for r in rows(["ip", "-j", "route", "show", "table", "local"])):
            return "the users' local route"
        if not lin:
            return None
        rt, net = routernet.GUARD_RT, subnet.split("/")
        if not any(r.get("priority") == rt and str(r.get("table")) == str(rt) and r.get("src") == net[0]
                   and str(r.get("srclen")) == net[1] for r in rows(["ip", "-j", "rule", "show"])):
            return "the rule of the guard"
        if not any(r.get("dst") == "default" and r.get("gateway") == lay["ready"] and r.get("dev") == lin
                   for r in rows(["ip", "-j", "route", "show", "table", str(rt)])):
            return "the guard's way to the router"
        return None

    def _socks_host_up(self, t: system.Target, st: dict) -> None:
        """Режим хоста (этап 2.4, часть 3в2): вход SOCKS5 работает, а правила панели с концом его кабеля среди интерфейсов
        клиентов стоят (этот проход их применил или они уже были такими — _applied_ifaces) — кабель (socksbox.ensure_cable,
        по факту каждый проход), пересылка и NAT его подсети (socksbox.hooks_on: Docker ставит пересылке DROP, «Напрямую» —
        MASQUERADE системы, как у серверов на хосте), потом страж входа — только в кабель к адресу хоста (_guard_socks), и
        лишь после этого — порт (_sync_socks_port). Раньше правил — нет: пакет с кабеля, которого правила ещё не знают, —
        не «от клиента» (как служба WireGuard — только после правил с awgw0). Кабель не лёг — закрытый страж и вслух, порт
        программе не передаётся."""
        if config.DRY_RUN or getattr(t, "kind", None) != "host":
            return
        from .. import socksbox
        srv, lay, net = getattr(t, "socks", None), getattr(t, "socks_lay", None), getattr(t, "socks_net", None)
        if srv is None or not lay or not net:
            return
        if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):
            return                  # правила с кабелем ещё не стоят: не раньше них
        try:
            made = socksbox.ensure_cable(lay, srv.pid, net)
            key = (srv.key, net, lay["subnet"])
            if made or getattr(self, "_socks_hooks_key", None) != key:
                back = socksbox.hooks_on(t.native, net)
                self._socks_hooks_key = key
                if back and not made and getattr(self, "_socks_hooks_seen", None) == key:
                    self.event("warn", Msg("ev.host_nat_back", n=back))     # кто-то стёр их (сброс iptables)
                self._socks_hooks_seen = key
        except Exception as e:  # noqa: BLE001 — кабеля нет: закрытый страж, сказано; порт программе не передаётся
            log.warning("SOCKS5 input: its cable to the host: %s", e)
            self._socks_closed(srv, msg_of(e))
            return
        self._guard_socks(t, st, srv)

    def _sync_socks_port(self, t: system.Target) -> None:
        """Порт входа SOCKS5 (С25): только после стража со связью (этот проход его проверил — _socks_guarded) — панель
        открывает его в сети хоста (TCP и UDP) и передаёт программе; каждый проход сверяется по её stats: программа
        перезапустилась (порта у неё нет), порт сменили — передать снова. Занят другой программой — ошибка один раз.
        Режим хоста (часть 3в2) — после правил с концом его кабеля среди интерфейсов клиентов (_applied_ifaces)."""
        from .. import socksbox, socksinput
        srv = getattr(t, "socks", None)
        if srv is None or getattr(self, "_socks_guarded", None) != srv.key:
            return
        ready = getattr(self, "_socks_fw_ok", False)
        if not ready and not getattr(self, "_socks_prog_ports", ()):
            return                  # файрвол порта не встал («Принимать подключения», первый слой — _socks_fw)
        if t.kind == "host":
            if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):
                return              # правила хоста ещё без кабеля (этот проход их не применил)
        elif not t.socks_net or t.socks_net not in (getattr(self, "ruleset", None) or ""):
            return                  # правила маршрутизатора ещё без его подсети (этот проход их не применил)
        port = (socksbox.read_conf(srv.hd) or awgserver.ServerConf()).port
        if not port:
            return
        try:
            got = socksbox.control(srv.hd, {"op": "stats"})
        except (OSError, ValueError) as e:
            self._socks_silent(srv, e)
            return
        self._socks_mute = None
        got = self._socks_heard(got)
        if got.get("conf") != socksbox.conf_sum(srv.hd):
            # в силе у программы — не тот файл настроек, что на диске (reload после записи пользователей не дошёл:
            # программа перезапускалась, сокет не ответил): перечитать — по факту, а не по памяти записи (этап 2.4,
            # часть 3б2: удалённый или выключенный пользователь не остаётся с доступом)
            try:
                log.info("SOCKS5 input: its settings are not the file on disk — reload: %s",
                         socksbox.control(srv.hd, {"op": "reload"}))
            except (OSError, ValueError) as e:
                log.info("SOCKS5 input: reload: %s", e)
        else:
            self._socks_ask_seen(srv.hd)
        if not ready:
            return                  # новый порт занят другой программой, а прежний у программы ещё есть: сверены только настройки
        res, fresh = getattr(self, "_socks_spare", None), getattr(self, "_socks_fresh", False)
        want, take = res[2:] if res and res[0] == port else (socksinput.extra_ports(port), ())
        mine, whole = set(got["udp"]), socksbox.port_ok(got, port)
        extra = tuple(p for p in want if p in mine or fresh and p in take)      # что есть и можно — остаётся всегда
        if extra != take:
            # решённого раньше запасного у программы нет. Отдан серверу VPN (socksbox.give_way) — не брать его минуту: конфиг с
            # этим портом ещё пишется. Программа только что запущена — решит следующий проход, сразу
            self._socks_spare = (port, time.monotonic(), want, extra) if whole else None
            if not whole:
                self.wake.set()
        if whole:
            self._socks_port_fail = None
            if mine == {port, *extra}:
                return
        # порт — среди портов программы ещё до передачи (Ч3б.08): сменят его до следующего прохода — прежний останется под
        # таблицей файрвола, пока программа его не отпустит; и когда она порт взяла, а ответить не успела
        self._socks_prog_ports = {port, *self._socks_prog_ports}
        try:
            ans = socksbox.hand_port(srv.hd, port, extra, got)
        except socksbox.PortBusy as e:
            self._socks_port_taken(port, e)
            return
        except (OSError, ValueError) as e:      # программа не ответила (порт она могла и взять): файрвол — как стоит
            self._socks_port_said(port, e)
            return
        self._socks_port_fail = None
        ans = ans if isinstance(ans, dict) else {}
        if ans.get("ok") is False:              # у предела дескрипторов сокеты не дошли: прежние работают, следующий проход — снова
            log.warning("SOCKS5 input: port %s: the program didn't take it: %s", port, ans.get("error"))
            return
        if ans.get("tcp"):                      # что слушает теперь — по её же ответу
            self._socks_prog_ports = {int(p) for p in ans["tcp"]}
        self._socks_prog_udp = {int(p) for p in ans.get("udp") or [port, *extra]}
        if not set(extra) <= self._socks_prog_udp:      # запасной успели занять: файрвол его больше не открывает
            self._socks_spare = (port, time.monotonic(), want, tuple(p for p in extra if p in self._socks_prog_udp))
        log.info("SOCKS5 input: port %s (TCP and UDP) is handed to the program: %s", port, ans)

    def _socks_ask_seen(self, hd: str) -> None:
        """Кто из пользователей SOCKS5 подключён и когда был последний раз — вместо рукопожатий VPN (этап 3.2, часть 5): «в сети» в
        списке, окне, боте и на личной странице. Спрашивается по адресам, помнится по ключу: адрес удалённого достанется другому, а
        ключ — никому; у программы, у которой в силе не наш файл, не спрашивается вовсе — там адрес может быть ещё прежнего. Время
        сдвигается не чаще раза в SEEN_STEP: иначе у подключённого оно новое каждый проход, и браузер перерисовывал бы вкладку.
        Программа не ответила — остаётся, что знали."""
        from .. import socksbox
        if not getattr(self, "clients", None):
            return
        mine = {c["ip"]: c["public_key"] for c in self.led if c.get("proto") == "socks" and c.get("enabled")}
        try:
            got = socksbox.seen(hd, list(mine)) if mine else {}
        except (OSError, ValueError) as e:
            log.info("SOCKS5 input: who is connected: %s", e)
            return
        now, was = int(time.time()), getattr(self, "socks_seen", None) or {}
        new = {pk: now - int(got[ip]) for ip, pk in mine.items() if ip in got}
        here = {c["public_key"] for c in self.clients}
        self.socks_seen = {pk: t for pk, t in was.items() if pk in here} | {
            pk: t for pk, t in new.items() if abs(t - was.get(pk, 0)) >= SEEN_STEP}     # часы перевели назад — тоже сдвиг
        for c in self.clients:                  # сразу, а не со списком следующего прохода
            if c["public_key"] in new:
                c["live"] = {"handshake": self.socks_seen[c["public_key"]]}

    def socks_open(self) -> bool:
        """Порт прокси уже у программы входа: до этого вход запущен, а подключиться к нему ещё нельзя — и занят ли порт другой программой,
        ещё не известно (панель открывает его после контейнера, правил и стража)."""
        from .. import socksbox
        sc = socksbox.read_conf(socksbox.host_dir())
        return sc is not None and sc.port in (getattr(self, "_socks_prog_udp", None) or ())

    def _socks_silent(self, srv: system.Target, e: Exception) -> None:
        """Программа входа не ответила. Только что запущена (падение, `docker stop`, включение, новая подсеть — Ч2а2.02) —
        ждать её следующим обычным проходом до 10 с незачем: поток дождётся ответа и разбудит проход, который отдаст ей порт.
        Молчит дольше SOCKS_MUTE (зависла, не запускается) — событие один раз (Ч3б.06); контейнер не пересоздаётся: при
        обычной долгой работе программы это обрывало бы всех (решение владельца)."""
        log.info("SOCKS5 input: the program doesn't answer yet (%s)", e)
        now = time.monotonic()
        mute = getattr(self, "_socks_mute", None) or {"since": now, "key": None, "said": False}
        self._socks_mute = mute
        if mute["key"] != srv.key:              # новый запуск контейнера
            mute["key"] = srv.key
            self._socks_prog_ports, self._socks_prog_udp = set(), None      # портов у неё ещё нет; запасные спросить (_socks_reserve)
            threading.Thread(target=self._socks_wait, args=(srv.hd,), name="socks-start", daemon=True).start()
        if not mute["said"] and now - mute["since"] >= SOCKS_MUTE:
            mute["said"] = True
            self.event("error", Msg("ev.socks_input_failed", error=Msg("sys.socks_silent")))

    def _socks_wait(self, hd: str) -> None:
        from .. import socksbox
        end = time.monotonic() + SOCKS_WAIT
        while time.monotonic() < end and not self.stop_ev.wait(0.2):
            try:
                socksbox.control(hd, {"op": "stats"}, timeout=2)
            except (OSError, ValueError):
                continue
            self.wake.set()
            return

    def _sync_wg_host(self, t: system.Target, st: dict) -> None:
        """Сервер WireGuard в режиме хоста (этап 2.2, часть 3): служба на хосте, «маршрутизатор» — сам хост. Цель прохода
        получает подсеть его клиентов из конфига на диске (t.wg_net — правила панели этого прохода смотрят и awgw0), его
        файлы (t.wg_files — список его клиентов и в проход, который службу только запускает, Ц2-01) и работающую службу
        (t.wg). Не запущенная служба запускается не здесь, а после правил панели с awgw0 (_wg_host_up):
        сервер — только после правил, как страж до сервера в режиме контейнера. Выключен (С7) — служба выключена и
        остановлена; запущенная руками — следующий проход остановит снова, а до того awgw0 в правилах закрыт
        (system.closed_ifaces) — ничего не проходит."""
        from .. import wginput
        t.wg, t.wg_net, t.wg_files = None, None, None
        self._wg_pending = None
        if not self.wg_on(st):
            self._wg_down = None
            try:
                if wginput.stop_host():
                    log.info("WireGuard server: off — %s is stopped and doesn't start by itself", system.WG_UNIT)
                    self.event("info", Msg("ev.wg_off_host"))
                self._wg_fail = self.wg_off_fail = None
                self._wg_retry = 0.0                    # включат снова — это новая попытка, а не повтор той, что не удалась
            except Exception as e:  # noqa: BLE001 — остановить не вышло: awgw0 и так закрыт в правилах панели
                self._wg_not_off(e)
            self._off_files("wg", t, st)            # новая установка: его файлы — сразу, без службы (часть 3в)
            self._off_server("wg", t)
            return
        self._on_server("wg", t)
        hd = wginput.host_dir()
        if self._wg_clash(t, system._client_net(t), hd, wginput.stop_host):
            return
        try:
            srv, net, done = wginput.ensure_host(t, system.awg_place(t), busy=lambda: self._wg_busy(t, st),
                                                 avoid=lambda: self._wg_avoid(t), hd=hd)
        except Exception as e:  # noqa: BLE001 — сервер WireGuard не встал: AmneziaWG работает дальше
            srv, net, done = None, wginput.subnet(hd), []
            if getattr(self, "_wg_fail", None) != str(e):
                self._wg_fail = str(e)
                log.warning("WireGuard server: %s", e)
                self.event("error", Msg("ev.wg_input_failed", error=msg_of(e)))
        if "waiting" in done:
            log.info("WireGuard server: the AmneziaWG subnet is not read in this pass — made by the next one")
        if "created" in done:
            self.event("info", Msg("ev.wg_created", port=(wginput.read_conf(hd) or awgserver.ServerConf()).port,
                                   net=net or "?"))
        t.wg_net = net
        # список его клиентов — с диска до вопросов к systemd: и в проход, который службу запускает, и когда systemd завис
        t.wg_files = wginput.files(hd) if net else None
        if srv is None:
            return
        quiet = self._wg_unclashed()
        if wginput.host_active():
            self._wg_fail = None
            t.wg = srv
            self._watch_wg(srv)
        else:
            # «включён» — только если её выключали (не включена); упавшую или остановленную руками — просто снова; после
            # пересечения подсетей (_wg_clash её выключил) — тоже без «включён»: человек её не выключал
            self._wg_pending = (srv, "created" in done or quiet or wginput.host_enabled())

    wg_off_fail = None          # почему WireGuard не выключился — ответ выключателя (users.update_wg)

    def _wg_not_off(self, e: Exception) -> None:
        """WireGuard выключают, а он не остановился (Ч2а5.03): раньше в журнале стояло «сервер не работает» — о том, который
        как раз работал, — а сам выключатель отвечал «выключен» без слова."""
        self.wg_off_fail = msg_of(e)
        if getattr(self, "_wg_fail", None) != str(e):
            self._wg_fail = str(e)
            log.warning("WireGuard: can't stop it: %s", e)
            self.event("error", Msg("ev.wg_off_failed", error=self.wg_off_fail))

    def _wg_clash(self, t: system.Target, awg_net: str | None, hd: str | None, stop) -> bool:
        """Подсети двух серверов пересеклись (проверка Ц, Ц1-01: ручная правка конфига, AWG_INIT_SUBNET новой установки
        поверх оставленных ключей WireGuard — всё, что обошло проверки при создании, смене подсети и копии): у маршрутизатора
        две одинаковые подсети — побеждает вторая, у всех клиентов AmneziaWG нет интернета, а панель «зелёная»; на хосте —
        два интерфейса с одним адресом. Сервер WireGuard тогда остановлен (stop — как выключатель: wginput.stop или
        stop_host), его подсети нет в правилах и его клиентов — в списке; AmneziaWG работает. Ошибка — один раз на пару
        подсетей, и в Telegram. Подсеть AmneziaWG не прочиталась — не знаем, не трогаем. → пересеклись ли."""
        from .. import wginput
        wg_net = wginput.subnet(hd) if hd else None
        if not (awg_net and wg_net and wginput.clash(awg_net, wg_net)):
            if getattr(self, "_wg_clashed", None) is not None:
                log.info("WireGuard: the subnets don't overlap any more")
                self._wg_clashed, self._wg_quiet_on = None, True
            return False
        t.wg, t.wg_net, t.wg_files = None, None, None
        self._wg_down = None
        try:
            stop()
        except Exception as e:  # noqa: BLE001 — не остановился: его подсети и так нет в правилах
            log.warning("WireGuard: can't stop it: %s", e)
        if getattr(self, "_wg_clashed", None) != (awg_net, wg_net):
            self._wg_clashed = (awg_net, wg_net)
            log.warning("WireGuard: its subnet %s overlaps the AmneziaWG subnet %s — stopped", wg_net, awg_net)
            self.event("error", Msg("ev.wg_input_failed", error=Msg("sys.wg_subnet_clash", wg=wg_net, awg=awg_net)))
        return True

    def _wg_unclashed(self) -> bool:
        """Сервер WireGuard снова запускается после пересечения подсетей (_wg_clash): событие «включён» не к месту — его не
        выключали. Отметка разовая."""
        quiet = bool(getattr(self, "_wg_quiet_on", False))
        self._wg_quiet_on = False
        return quiet

    def _wg_host_up(self, t: system.Target) -> None:
        """Режим хоста: служба WireGuard не запущена (новая, включили, упала) — запустить, когда правила панели с awgw0
        стоят (этот проход их применил или они уже были такими): `systemctl enable --now` — и после перезагрузки она
        поднимается сама, её ExecStartPre сначала ставит правила «до панели». Не запустилась — событие один раз, следующая
        попытка не чаще раза в WG_HOST_RETRY."""
        pend = getattr(self, "_wg_pending", None)
        self._wg_pending = None
        if config.DRY_RUN or pend is None or t.kind != "host":
            return
        if config.WG_IFACE not in getattr(self, "_applied_ifaces", ()):
            return                          # правила с awgw0 ещё не стоят: не раньше них
        now = clock()
        if now < getattr(self, "_wg_retry", 0.0):
            return
        srv, quiet = pend
        from .. import wginput
        try:
            wginput.start_host(srv)
        except Exception as e:  # noqa: BLE001
            self._wg_retry = now + WG_HOST_RETRY
            if getattr(self, "_wg_fail", None) != str(e):
                self._wg_fail = str(e)
                log.warning("WireGuard server: can't start it: %s", e)
                self.event("error", Msg("ev.wg_input_failed", error=msg_of(e)))
            return
        self._wg_retry, self._wg_fail = 0.0, None
        log.info("WireGuard server: %s is started", system.WG_UNIT)
        if not quiet:
            self.event("info", Msg("ev.wg_on"))         # был выключен — снова работает и поднимается сам (С7)
        t.wg = srv
        self.wake.set()                     # клиенты WireGuard в списке и учёте — следующим проходом, сразу

    @staticmethod
    def awg_on(st: dict) -> bool:
        """Выключатель AmneziaWG (`settings.awg_on`, этап 2.3, часть 1б; Р3, С7): нет записи или непонятное значение —
        включён (у всех, кто его не трогал; ошибка в файле не должна молча закрывать VPN)."""
        return protos.is_on(st, "awg")

    def _sync_awg_switch(self, t: system.Target, st: dict) -> None:
        """Выключатель AmneziaWG (этап 2.3, часть 1б; Р3, С7). Выключен — сервер AmneziaWG этой цели — его файлы
        (system.AwgOff: discover): вход остановлен, политика перезапуска Docker — «no» (прежняя — в data/awg-off.json, её
        вернёт включение), свой — с закрытым файлом стража; на хосте служба awg-quick@awg0 выключена. Запущенный руками —
        следующий проход останавливает снова, а до того его клиентов правила не пускают никуда: в маршрутизаторе его подсети
        нет (system.input_nets), на хосте awg0 закрыт (system.closed_ifaces). Включили — вход запустил discover (ворота у
        поставленного не панелью), на хосте службу запустит _awg_host_up после правил с awg0. События — здесь."""
        if config.DRY_RUN:
            return
        got = list(system.awg_switched)
        del system.awg_switched[:len(got)]
        back = any(what == "back" for what, _ in got)
        srv = system.server_of(t)
        for what, x in got:
            if what == "back":
                # включили с новыми порт, подсетью или маскировкой (часть 1г), а сервер с ними не поднялся: работает с прежними
                self._awg_fail = None
                self.event("warn", Msg("ev.awg_on_back"))
            elif what == "on":
                self._awg_fail = None
                if not back:
                    self.event("info", Msg("ev.awg_on"))
            elif getattr(self, "_awg_fail", None) != x:
                self._awg_fail = x
                log.warning("AmneziaWG: can't switch it on: %s", x)
                self.event("error", Msg("ev.awg_on_failed", error=system.why_down(x, awgserver.port_of(srv.read_file(srv.conf_path) or ""))))
        gone = isinstance(srv, system.AwgOff) and srv.missing
        if gone and not getattr(self, "_awg_gone", False) and t.kind == "router":
            self._gate_left()                   # контейнера нет: закрывать его порт больше не от кого
        self._awg_gone = gone
        if self.awg_on(st):
            # выключатель «включён», а контейнер остановлен командой Docker (часть 1г), удалён (Ч2а2.01) или не запускается
            # (Ш3.10): цель — как у выключенного, сказать один раз на остановку (и в Telegram): VPN AmneziaWG не работает, пока
            # его не запустят, не вернут или не выключат. Контейнер, который падает по кругу, — не чаще раза в AWG_DOWN_SAY
            down = isinstance(srv, system.AwgOff) and srv.down is not None
            hand = down or isinstance(srv, system.AwgOff) and srv.hand
            if hand and getattr(self, "_awg_hand", None) != srv.key:
                log.warning("AmneziaWG: container %s is %s", srv.name,
                            "down" if down else "gone" if gone else "stopped by a Docker command")
                if not down:
                    self.event("error", Msg("ev.awg_gone" if gone else "ev.awg_hand_stopped"))
                elif clock() - getattr(self, "_awg_down_at", -AWG_DOWN_SAY) >= AWG_DOWN_SAY:
                    self._awg_down_at = clock()
                    self.event("error", srv.off_msg())
            self._awg_hand = srv.key if hand else None
            return
        self._awg_retry = 0.0                   # включат снова — это новая попытка, а не повтор той, что не удалась (_awg_host_up)
        if not isinstance(srv, system.AwgOff):
            return
        try:
            if srv.base_kind == "host":
                stopped, ev = system.awg_switch_off_host(t), "ev.awg_off_host"
            else:
                stopped, ev = system.awg_switch_off_container(srv.name), "ev.awg_off"
            self._awg_fail = None
        except Exception as e:  # noqa: BLE001 — не остановился: его клиентов и так не пускают правила (подсеть, интерфейс)
            if getattr(self, "_awg_fail", None) != str(e):
                self._awg_fail = str(e)
                log.warning("AmneziaWG: can't switch it off: %s", e)
                self.event("error", Msg("ev.awg_off_failed", error=msg_of(e)))
            return
        if stopped:
            self.event("info", Msg(ev))

    def _awg_host_up(self, t: system.Target, st: dict) -> None:
        """Режим хоста: AmneziaWG включили снова (запись data/awg-off.json ещё есть) — его службу запустить, когда правила
        панели с awg0 среди интерфейсов клиентов (не закрытым) стоят: сервер — только после правил, как служба WireGuard
        (_wg_host_up). Не запустилась — событие один раз, следующая попытка не чаще раза в WG_HOST_RETRY."""
        if config.DRY_RUN or t.kind != "host" or not self.awg_on(st) or system.awg_is_off(t):
            return
        if system.awg_off_load().get("mode") != "host":
            return
        if t.iface not in getattr(self, "_applied_ifaces", ()) or t.iface in getattr(self, "_applied_closed", ()):
            return                          # правила с открытым awg0 ещё не стоят: не раньше них
        now = clock()
        if now < getattr(self, "_awg_retry", 0.0):
            return
        try:
            system.awg_switch_on_host(t)
        except Exception as e:  # noqa: BLE001
            self._awg_retry = now + WG_HOST_RETRY
            if getattr(self, "_awg_fail", None) != str(e):
                self._awg_fail = str(e)
                log.warning("AmneziaWG server: can't start it: %s", e)
                self.event("error", Msg("ev.awg_on_failed", error=msg_of(e)))
            return
        self._awg_retry, self._awg_fail = 0.0, None
        back = any(what == "back" for what, _ in system.awg_switched)
        system.awg_switched.clear()
        # новые порт, подсеть или маскировка не поднялись — прежние обратно (часть 1г): «вернулись прежние», а не «включён»
        if back:
            self.event("warn", Msg("ev.awg_on_back"))
        else:
            self.event("info", Msg("ev.awg_on"))
        self.wake.set()                     # его клиенты в списке и учёте, NAT PostUp — следующим проходом, сразу

    @staticmethod
    def wg_on(st: dict) -> bool:
        """Выключатель WireGuard (`settings.wg.on`, С7): нет записи — включён (новые и обновившиеся, решение владельца
        2026-12-04); непонятное значение — тоже включён (как у «Клиенты видят друг друга»: ошибка не должна молча
        закрывать VPN)."""
        return protos.is_on(st, "wg")

    def _watch_wg(self, srv: system.Target) -> bool:
        """«Интерфейс пропал» у входа WireGuard — как у сервера AmneziaWG (_watch_server): контейнер работает, а awgw0 нет
        (ядро завершило amneziawg-go при нехватке памяти, его убили руками) — клиенты WireGuard без связи, а Docker его не
        перезапустит: процесс контейнера жив. Не сразу (SERVER_GRACE: при запуске интерфейс поднимается не мгновенно), дальше
        с растущими паузами (SERVER_PAUSES); перезапуск — start.sh ставит стража раньше сервера, ворота не нужны. Свои
        отметки — у сервера AmneziaWG свои: пропажа одного не сбивает паузы другого. → перезапускала ли (прежний процесс
        входа в этом проходе уже не тот: его не трогать — страж, клиенты, «работает» в API)."""
        now = clock()
        if srv.is_up():
            self._wg_down, self._wg_tries, self._wg_next = None, 0, 0.0
            return False
        if getattr(self, "_wg_down", None) is None:
            self._wg_down, self._wg_tries, self._wg_next = now, 0, 0.0
        if now - self._wg_down < SERVER_GRACE or now < self._wg_next:
            return False
        self._wg_tries += 1
        self._wg_next = now + SERVER_PAUSES[min(self._wg_tries, len(SERVER_PAUSES)) - 1]
        self.event("warn", Msg("ev.wg_iface_gone", iface=srv.iface))
        try:
            srv.restart()
        except Exception as e:  # noqa: BLE001
            self.event("error", Msg("ev.wg_input_failed", error=msg_of(e)))
        self.wake.set()             # пара veth и страж нового контейнера — следующим проходом, сразу
        return True

    def _wg_guard_file(self, t: system.Target, st: dict, net: str) -> str:
        """Файл стража входа WireGuard до его первого запуска (дальше его пишет _guard_input каждым изменением)."""
        return routernet.guard_ruleset(config.WG_IFACE, t.link, net, self.guard_dns(t, st), (),
                                       c2c=self.c2c(st, "wg"), input_ip=t.link["wg"])

    def _wg_busy(self, t: system.Target, st: dict) -> list[str]:
        """Что подсеть WireGuard не должна задеть (С8): связь, сети Docker и интерфейсов хоста, адреса выходов из их
        конфигов, входящие и исходящие адреса сервера. Подсеть AmneziaWG wginput берёт сам."""
        from .. import srcaddr, wginput
        busy = [(getattr(t, "link", None) or {}).get("subnet"), *system.awg_held_nets()]    # и «последний рабочий» (1г)
        try:
            busy += list(system.docker_nets()[0])
        except Exception:  # noqa: BLE001
            pass
        busy += wginput.host_nets()
        for u in st.get("upstreams") or ():
            try:
                busy.append(self.parsed(u).address)
            except Exception:  # noqa: BLE001
                continue
        s = st.get("settings") or {}
        own = [x for p in protos.PROTOS for x in (*(protos.get(st, p, "extra_hosts") or []), protos.get(st, p, "client_host"))]
        for a in [*srcaddr.out_hosts(st), *own, s.get("public_host")]:
            ip = srcaddr.ipv4(a) if isinstance(a, str) else None
            if ip:
                busy.append(f"{ip}/32")
        return [b for b in busy if b]

    @staticmethod
    def _wg_avoid(t: system.Target) -> list[int]:
        """Порты, которые вход WireGuard не берёт: порт AmneziaWG и панели (С9) и порт входа SOCKS5 из его файла (выключенный
        его не слушает — занятым не виден; этап 2.5, часть 3в)."""
        from .. import socksbox
        out = [config.PANEL_PORT]
        try:
            out.append(awgserver.parse(t.server.read_file(t.server.conf_path) or "").port)
        except Exception:  # noqa: BLE001
            pass
        try:
            out.append((socksbox.read_conf() or awgserver.ServerConf()).port)
        except Exception:  # noqa: BLE001
            pass
        return out + system.awg_held_ports()     # и порт «последнего рабочего» выключенного AmneziaWG (часть 1г)

    # ------------------------------------------------------ кто отвечает на DNS клиентов, и правила «до панели»
    def _dns_moved(self, t: system.Target, timeout: int = 15) -> None:
        """Отвечает на DNS клиентов теперь другой (Ч1б.03) — соединения DNS, начатые прежним путём, прочь: в сети маршрутизатора
        или хоста; в сетях входов — вместе со стражем (_guard_input, _guard_socks)."""
        routernet.flush_dns(t, self._nets_of_clients(t), timeout=timeout)

    def _nets_of_clients(self, t: system.Target) -> list[str]:
        """Подсети клиентов всех серверов — в сети маршрутизатора или хоста — и сети за клиентами."""
        if t.kind == "router":
            nets = [n for n, _ in system.input_nets(t)]
        else:
            # awg_net — подсеть сервера, чья папка уже отложена (app.leave --host)
            nets = [system._client_net(system.server_of(t)) or getattr(t, "awg_net", None), getattr(t, "wg_net", None), getattr(t, "socks_net", None)]
        return [n for n in nets if isinstance(n, str)] + [n for n, _, _ in self.behind_rows()]

    def _save_router_hold(self, t: system.Target, st: dict, restore: bool) -> None:
        """Файлы маршрутизатора «до панели» (router.sh ставит их при запуске, до адреса готовности): правила панели (с
        «Вернуть всё напрямую» — только подмена адреса клиентов: без панели всё идёт напрямую), IPv6, маршруты к клиентам.
        Имя интерфейса связи — LINK_TOKEN: настоящее подставит скрипт (имена eth* меняются, П34)."""
        if restore:
            text = routernet.restore_ruleset(routernet.LINK_TOKEN)
        else:
            text = self.hold_ruleset(t, st, iface=routernet.LINK_TOKEN)
        t.write_file(routernet.ROUTER_HOLD, text, 0o600)
        t.write_file(routernet.ROUTER_HOLD6, v6_ruleset(routernet.LINK_TOKEN), 0o600)
        t.write_file(routernet.ROUTER_ROUTES, routernet.routes_text(self._router_routes(t)), 0o600)

    def _sync_guard(self, t: system.Target, st: dict) -> None:
        """Страж в каждом входе (контейнер AmneziaWG, вход WireGuard — этап 2.2): трафик клиентов — только маршрутизатору
        (routernet.guard_ruleset). Свой контейнер ставит его сам из файла рядом с конфигом до сервера (start.sh);
        поставленный не панелью — панель, а его порт до этого закрыт воротами (О1, У7): ворота открываются только после
        стража — и только свои (у каждого входа свои ворота). Каждый проход сверяется с ключом (вход перезапущен — новый
        ключ; «DNS на сервере», DNS приложения — новый текст). Новый вход AmneziaWG — заодно убрать из его сети прежние
        правила и выходы панели (обновление с 1.26.0: всё переехало в маршрутизатор)."""
        if config.DRY_RUN or t.kind != "router":
            system.gate_open()
            return
        if system.awg_is_off(t):
            self._guard_key = None              # выключен (этап 2.3, часть 1б): его входа нет — и стража; включат — заново
        else:
            self._guard_input(t, st, t.server, "awg")
        wg = getattr(t, "wg", None)
        if wg is not None:
            self._guard_input(t, st, wg, "wg")
        socks = getattr(t, "socks", None)
        if socks is not None:
            self._guard_socks(t, st, socks)         # вход SOCKS5 (этап 2.4, часть 3б): свой страж — на его исходящем

    def _guard_input(self, t: system.Target, st: dict, srv: system.Target, proto: str) -> None:
        """Страж одного входа. proto "awg" — контейнер AmneziaWG (ключи прохода `_guard_key`, `_guard_fail`), "wg" — вход
        WireGuard (`_guard_key_wg`, `_guard_fail_wg`): у каждого входа своё «уже стоит» и своё «сказали один раз»."""
        lay = t.link
        sfx = "" if proto == "awg" else "_" + proto
        me = lay["awg"] if proto == "awg" else lay["wg"]
        subnet = t.client_net() if proto == "awg" else getattr(t, "wg_net", None)
        # «DNS на сервере» (один на все протоколы): порт 53 клиентов — к программе в маршрутизаторе
        dns_to = self.guard_dns(t, st)
        # свой контейнер (start.sh ставит стража сам) — и тот, у которого файла стража ещё нет (guard_capable)
        own = srv.sets_own_rules() or (isinstance(srv, system.ContainerTarget) and srv.guard_capable())
        direct = []
        if proto == "awg" and not dns_to:
            got = getattr(self, "_dock", None)
            amn = list(got[2]) if got else []               # AmneziaDNS: его адрес вписывает клиентам приложение
            if not own:
                direct = amn
            elif amn:
                # свой контейнер, в который установщик перенёс сервер контейнера приложения (этап 2.3, часть 5а): его
                # клиенты с прежними конфигами спрашивают AmneziaDNS, а маршрутизатор не в его сети — установщик подключил
                # контейнер к ней; DNS приложения — прямо отсюда, со своей подменой адреса (nat_direct: свой start.sh NAT не
                # ставит). Свой контейнер вне этой сети — как раньше, без исключения
                direct = routernet.reachable(amn, srv.ns(["ip", "-j", "-4", "addr"], check=False).stdout,
                                             skip=(srv.iface,))
        nat_direct = own and bool(direct)
        if not subnet:
            log.warning("guard of %s: no client subnet in the server config", srv.name)
            self._guard_closed(srv, Msg("srv.no_address"), proto)   # и ворота не открываются: не своим NAT мимо (Ф1-01)
            return
        c2c = self.c2c(st, proto)               # «Клиенты видят друг друга» (Ф1-04) — у каждого протокола своё
        file_text = routernet.guard_ruleset(srv.iface, lay, subnet, dns_to, direct, c2c=c2c, input_ip=me,
                                            nat_direct=nat_direct)
        p = srv.ns(["ip", "-j", "-4", "addr"], check=False)
        lin, idx = routernet.link_of(p.stdout, me)
        if not lin and self._input_gone(srv, proto):
            return
        self._link_lost(srv, proto, not lin, getattr(t, "link_refused", None) if proto == "awg" else None, me)
        # номер интерфейса связи — в ключе: пару veth (запасной способ) панель кладёт заново с тем же именем, а маршруты
        # стража на прежнем интерфейсе пропали вместе с ним
        key = (srv.key, file_text, lin, idx)
        if key == getattr(self, "_guard_key" + sfx, None):
            gone = self._guard_gone(srv, file_text if own else None, lin, lay["ready"], c2c=c2c, direct=direct)
            if not gone:
                # страж на месте, а ворота эта панель ещё держит: Docker не ответил на перезапуск за срок, nft не снял их с
                # первого раза — сами они не откроются (Ч2а3.03)
                if system.gate_pending():
                    system.gate_open(ports=system.input_ports(srv))
                return
            # по факту, а не по памяти (проверка Ф): стража убрала чужая программа (Ф1-05) или удалили файл стража своего
            # контейнера — его start.sh после перезапуска шёл бы своим NAT мимо маршрутизатора (Ф1-06)
            log.warning("guard of %s: %s is gone — it is put again", srv.name, gone)
        had = routernet.guard_standing(srv)       # страж уже был (перезапуск панели) — записи соединений не трогать (Ф1-03)
        # вход не в сети связи — стражу некуда пускать: интерфейса с таким именем нет, строка «в связь» не совпадёт ни с
        # чем — трафик клиентов в отказ, а не мимо
        live = routernet.guard_ruleset(srv.iface, lay, subnet, dns_to, direct, link=lin or "awgr-nolink", c2c=c2c,
                                       input_ip=me, nat_direct=nat_direct)
        try:
            if own:
                d = os.path.dirname(srv.conf_path)
                srv.write_file(os.path.join(d, routernet.GUARD_NAME.format(iface=srv.iface)), file_text, 0o600)
                srv.write_file(os.path.join(d, routernet.GUARD6_NAME.format(iface=srv.iface)),
                               routernet.guard6_ruleset(srv.iface), 0o600)
            path = os.path.join(RUN_DIR, f"guard{sfx}.nft")
            with open(path, "w") as f:
                f.write(live)
            srv.ns(["nft", "-f", path], timeout=30)
            path6 = os.path.join(RUN_DIR, f"guard6{sfx}.nft")
            with open(path6, "w") as f:
                f.write(routernet.guard6_ruleset(srv.iface))
            srv.ns(["nft", "-f", path6], check=False, timeout=30)
            if lin:
                batch = os.path.join(RUN_DIR, f"guard-ip{sfx}.batch")
                with open(batch, "w") as f:
                    f.write("\n".join(routernet.guard_routes(srv.iface, lay, subnet, lin, direct, c2c=c2c)) + "\n")
                srv.ns(["ip", "-force", "-batch", batch], check=False, timeout=30)
                srv.ns(["ip", "neigh", "flush", "dev", lin], check=False, timeout=10)
            for kv in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.default.rp_filter=2"):
                srv.ns(["sysctl", "-qw", kv], check=False)
        except Exception as e:  # noqa: BLE001 — страж не встал: ворота остаются закрытыми, пока он не встанет
            log.warning("guard of %s: %s", srv.name, e)
            self._guard_closed(srv, msg_of(e), proto)   # и закрытый страж, не NAT входа мимо маршрутизатора (Ф1-01)
            return
        new_input = (getattr(self, "_guard_key" + sfx, None) or (None,))[0] != srv.key
        setattr(self, "_guard_key" + sfx, key)
        if lin:
            setattr(self, "_guard_fail" + sfx, None)        # без связи страж стоит, но закрыт: «не работает» не снимать (_link_lost)
        # первый страж этого входа у этой панели — и ворота, которые закрыла не она: прежняя панель упала сразу после запуска
        # входа (Ч2а3.03), откат — его перенос умер, установщик запустил панель снова (Х1-07); страж стоит — порт открыть
        # можно. Только свои порты: ворота другого входа держат его клиентов до его стража (этап 2.2)
        system.gate_open(always=new_input, ports=system.input_ports(srv))
        if new_input and proto == "awg":
            self._gate_left(system.input_ports(srv))
        if new_input:
            # маршрутизатор мог помнить прежний адрес оборудования входа (вход перезапущен или пересоздан)
            t.ns(["ip", "neigh", "flush", "to", me], check=False, timeout=10)
            if proto == "awg":
                self._clean_input(srv, flush=not had)
            elif not had:
                routernet.flush_clients(srv)    # записи, начатые до стража (его не было), — заново, уже через него
        if had:
            routernet.flush_dns(srv, [subnet])  # прежний страж мог вести порт 53 иначе («DNS на сервере»; Ч1б.03)

    @staticmethod
    def _gate_left(mine=()) -> None:
        """Ворота портов, которых у входа AmneziaWG нет (mine — его), — прочь (Ч6.24): смена порта при включении оборвалась сразу после
        пересоздания контейнера — ворота прежнего порта остались, и другая программа на нём не получала ни одного пакета до
        перезагрузки сервера. Кроме порта входа WireGuard: он, может быть, как раз запускается через свои."""
        from .. import wginput
        try:
            keep = {wginput.read_conf().port}
        except Exception:  # noqa: BLE001 — конфига нет или не прочитался
            keep = set()
        left = system.gate_ports() - set(mine) - keep
        if left:
            log.info("ports %s are not the AmneziaWG server's any more — not closed any more", sorted(left))
            system.gate_open(ports=sorted(left), always=True)

    def _guard_closed(self, srv: system.Target, why, proto: str = "awg") -> None:
        """Страж не встал (нет подсети клиентов, ошибка применения): вход закрыт — VPN нет ни у кого из его клиентов, пока
        это держится. Событие и уведомление — один раз на вход, пока страж снова не встанет: иначе панель «зелёная», а
        причина — только в журнале (проверка Х, Х1-06). Вход перезапустился, пока проход им занимался, — ничего не закрыто (_input_gone)."""
        if self._input_gone(srv, proto):
            return
        routernet.close_input(srv)
        self._guard_said(srv, why, proto)

    def _guard_said(self, srv: system.Target, why, proto: str) -> None:
        """Вход закрыт: событие (и Telegram) — один раз на вход, «не работает» в шапке и на «Сервере» (servers_now) — пока так."""
        attr = "_guard_fail" + ("" if proto == "awg" else "_" + proto)
        if getattr(self, attr, None) != srv.key:
            setattr(self, attr, srv.key)
            key = {"awg": "ev.guard_closed", "wg": "ev.guard_closed_wg", "socks": "ev.guard_closed_socks"}[proto]
            self.event("error", Msg(key, name=srv.name, error=why))

    def _input_gone(self, srv: system.Target, proto: str) -> bool:
        """Процесса входа, с которым работал проход, уже нет: контейнер упал или перезапустился посреди прохода. Стража не поставить —
        некуда, а новому его ставит start.sh или следующий проход: тревога «VPN закрыт» была бы ложной, и «снова открыт» за ней не
        приходит (Я1б.07). Проход — сразу, но один на этот процесс: Docker может ещё долго называть мёртвый."""
        if not srv.gone():
            return False
        setattr(self, "_guard_key" + ("" if proto == "awg" else "_" + proto), None)
        if getattr(self, "_gone_key", None) != srv.key:
            self._gone_key = srv.key
            self.wake.set()
        return True

    def _link_lost(self, srv: system.Target, proto: str, lost: bool, why, ip: str) -> None:
        """Вход работает, а в сети связи его нет (lost): Docker отказал подключить (why — чем), интерфейс убрали. Страж тогда закрыт, и у
        клиентов входа нет ничего, а панель была зелёной (Я1б.09). Сказать — со второго прохода подряд: первый мог застать само
        подключение."""
        attr = "_linkless" + ("" if proto == "awg" else "_" + proto)
        if lost and getattr(self, attr, None) == srv.key:
            self._guard_said(srv, why or Msg("sys.router_no_link", name=srv.name, ip=ip), proto)
        setattr(self, attr, srv.key if lost else None)

    def _guard_gone(self, srv: system.Target, file_text: str | None, lin: str | None, ready: str, c2c: bool = False,
                    direct=()) -> str | None:
        """Что из стража пропало у входа, который панель уже вела: таблица, правило маршрута, сама дорога в таблице
        стража (маршрут на адрес готовности), правила «клиенты видят друг друга» и DNS приложения, когда они должны быть,
        или (свой контейнер — file_text) файл рядом с конфигом. И таблица, и файл — те ли: закрытый страж сходил за настоящего
        (Щ4.08, routernet.guard_way). Каждая часть — по факту: стирают и по одной (урок «частичный сброс»;
        проверка Ц, Ц1-05 — пропал только маршрут таблицы 7000: правило на месте, пакеты клиентов шли по основной таблице
        входа в отказ стража — VPN закрыт, а панель стража не ставила). Всё на месте — None."""
        way = routernet.guard_way(srv, lin or "", ready)
        if way is None:
            return "the table"
        if lin:
            if not way:
                return "the way to the router (the guard is a closed one)"
            if f"lookup {routernet.GUARD_RT}" not in (
                    srv.ns(["ip", "rule", "list", "pref", str(routernet.GUARD_RT)], check=False).stdout or ""):
                return "the route rule"
            if f"default via {ready} " not in (
                    srv.ns(["ip", "route", "show", "table", str(routernet.GUARD_RT)], check=False).stdout or ""):
                return "the route"
            prefs = [routernet.GUARD_RT - i for i in range(1, min(len(set(direct)), 7) + 1)]
            if c2c:
                prefs.append(routernet.GUARD_C2C)
            for pref in prefs:
                if not (srv.ns(["ip", "rule", "list", "pref", str(pref)], check=False).stdout or "").strip():
                    return f"the rule {pref}"
        if file_text is not None and srv.read_file(os.path.join(
                os.path.dirname(srv.conf_path), routernet.GUARD_NAME.format(iface=srv.iface))) != file_text:
            return "the file"
        return None

    def _clean_input(self, srv: system.Target, flush: bool = True) -> None:
        """Из сети входа — всё, что панель ставила туда до 1.27.0 (routernet.clean_input): при обновлении с 1.26.0 у
        контейнера, поставленного не панелью, сеть та же. Страж уже стоит — трафик клиентов идёт только маршрутизатору.
        Записи соединений клиентов — прочь, только если стража до этого не было (переезд: записи с подменой адреса NAT
        входа). Перезапуск панели при стоящем страже их не трогает: соединения, где следующим говорит сервер (загрузка,
        SSH), иначе вставали — ответ сервера страж принимал за новое соединение из связи (проверка Ф, Ф1-03)."""
        routernet.clean_input(srv)
        if flush:
            routernet.flush_clients(srv)

    def hold_ruleset(self, t: system.Target, st: dict, iface: str | None = None) -> str:
        """Правила «до панели»: туннелей ещё нет — выходы в блок, а не их резерв (как П17). Файл «до панели» (_save_hold,
        _save_router_hold) и откат ниже 1.27.0 (app.leave: прежние правила во вход до снятия стража)."""
        self._holding = threading.get_ident()
        try:
            return self.build_ruleset(t, st, None, hold=True, iface=iface)
        finally:
            self._holding = None

    def _hold_path(self, t: system.Target) -> str | None:
        """Где лежит файл правил «до панели» (HOLD_FILE) — там, где его применит сам сервер при запуске:
        на хосте — служба awg-quick (system.UNIT_TEXT), в контейнере — только в нашем (awg-server/start.sh);
        в контейнере приложения AmneziaVPN его никто не применит, и писать туда незачем."""
        if t.kind == "router":
            return routernet.ROUTER_HOLD        # режим контейнера (1.27.0): применяет router.sh маршрутизатора
        path = os.path.join(os.path.dirname(t.conf_path), system.HOLD_NAME.format(iface=t.iface))
        if t.kind == "host":
            return path
        if t.kind != "container":
            return None
        ok = self._hold_ok.get(t.key)
        if ok is None:
            start = t.read_file("/opt/amnezia/start.sh")
            gone = getattr(t, "gone", None)
            if start is None and gone is not None and gone():
                # контейнер упал, пока проход на него смотрел: «не прочитался» — не «не наш», и запоминать нечего. Иначе
                # своему контейнеру панель выключала автозапуск Docker как контейнеру не панелью, следующим проходом
                # забывала об этом — и после перезагрузки сервера его не запускал никто (стенд части 2б, с 1.26.0)
                self._hold_unknown = t.key
                return None
            ok = "awgr-hold" in (start or "")
            self._hold_ok = {t.key: ok}
        self._hold_unknown = None
        return path if ok else None

    def _save_hold(self, t: system.Target, st: dict) -> None:
        """Файл правил «до панели»: сервер ставит их сам при запуске, до подъёма интерфейса — после
        перезапуска контейнера или перезагрузки хоста клиенты не идут мимо выходов, пока панель не
        применила свои. Это те же правила, что остаются при остановке панели. С «Когда панель останавливают:
        Вернуть всё напрямую» (on_stop = restore) файла нет: тогда без панели всё должно идти напрямую."""
        if config.DRY_RUN:
            return
        restore = st["settings"].get("on_stop") == "restore"
        # strict меняет эти правила, даже когда посредник работает и применённые правила те же. И любая правка настроек (_st_rev): файл
        # считается не как набор в силе — выбрали вместо «Напрямую» выход, который сейчас лежит с резервом «Напрямую», и набор тот же,
        # а после перезагрузки прежний файл пустил бы клиента напрямую, хотя выходы до панели закрыты (Я1б.01)
        key = (self.applied_hash, restore, t.key, self.strict(st), str(getattr(self, "_road_mtu", None)),   # и размеры туннелей (маршруты)
               getattr(self, "_st_rev", None))
        if key == self._hold_key:
            return
        try:
            path = self._hold_path(t)
            if path and t.kind == "router":
                self._save_router_hold(t, st, restore)
            elif path:
                path6 = os.path.join(os.path.dirname(path), system.HOLD6_NAME.format(iface=t.iface))
                wgp = self._wg_hold_paths(t)
                if restore:
                    for p in (path, path6, *(wgp[1:] if wgp else ())):
                        try:
                            os.unlink(t.host_path(p))
                        except FileNotFoundError:
                            pass
                    if wgp:
                        # служба WireGuard без правил не запускается — этот файл ей разрешает: без панели всё напрямую
                        from .. import wginput
                        t.write_file(wgp[0], wginput.HOLD_RESTORE, 0o600)
                else:
                    # после перезагрузки, до панели, не известно, работает ли выход: блок, а не его резерв (как П17)
                    text = self.hold_ruleset(t, st)
                    # IPv6 клиентов до панели (П11): режим хоста — и awgw0, одной таблицей у обеих служб
                    text6 = v6_ruleset(system.client_ifaces(t) + system.closed_ifaces(t))
                    t.write_file(path, text, 0o600)
                    t.write_file(path6, text6, 0o600)
                    if wgp:
                        # служба WireGuard на хосте ставит те же правила (с обоими интерфейсами), если таблицы панели нет
                        t.write_file(wgp[0], text, 0o600)
                        t.write_file(wgp[1], text6, 0o600)
        except Exception as e:  # noqa: BLE001  — не мешает работе: сработает при следующем применении
            log.warning("rules before the panel starts: %s", e)
            return
        self._hold_key = key

    @staticmethod
    def _wg_hold_paths(t: system.Target) -> tuple[str, str] | None:
        """Файлы правил «до панели» службы WireGuard на хосте (часть 3 этапа 2.2) — пока в папке есть его конфиг (включён
        он или нет: выключенная служба их не читает, а правила в них те же). Не режим хоста или сервера нет — None."""
        if t.kind != "host":
            return None
        from .. import wginput
        try:
            hd = wginput.host_dir()
        except Exception:  # noqa: BLE001
            return None
        if not hd or not os.path.exists(t.host_path(f"{hd}/{config.WG_IFACE}.conf")):
            return None
        return wginput.hold_paths(hd)

    def _app_autostart(self, t: system.Target, st: dict) -> None:
        """Контейнер приложения AmneziaVPN (правила «до панели» ему не поставить, _hold_path): автозапуск Docker
        выключен, запускает его панель (system.start_app_container) — иначе после перезагрузки он поднимался раньше
        панели, и клиенты секунды шли мимо выходов (Л10.01). Каждый проход: приложение могло вернуть свою политику. С
        «Вернуть всё напрямую» — прежняя политика (без панели всё должно работать, как было)."""
        if config.DRY_RUN:
            return
        routed = t.kind == "router"
        if routed:
            t = system.server_of(t)         # контейнер AmneziaWG — вход (1.27.0)
        if t.kind != "container":
            return
        try:
            if routed:
                # режим контейнера: свой — только тот, чей start.sh ставит стража до сервера (образ 1.27.0+). Свой на образе
                # до 1.27.0 (обновление не смогло его пересоздать) после перезапуска ставил бы правила «до панели» дня
                # обновления и свой NAT — мимо маршрутизатора; с ним — как с поставленным не панелью (проверка Ф, Ф2-01)
                start = t.read_file("/opt/amnezia/start.sh")
                if start is None and t.gone():
                    return                              # упал под рукой: не узнать — решит следующий проход
                own = "awgr-guard" in (start or "")
                if not own and "awgr-hold" in (start or "") and getattr(self, "_old_image_key", None) != t.key:
                    self._old_image_key = t.key
                    self.event("warn", Msg("ev.input_old_image", name=t.name))
            else:
                own = bool(self._hold_path(t))
            if own:
                system.app_autostart_forget(t.name)     # свой контейнер под именем бывшего контейнера приложения (Т14)
                return
            if getattr(self, "_hold_unknown", None) == t.key:
                return                                  # свой или нет — не узнать (упал под рукой): решит следующий проход
            # проверка «идёт установщик» и выключение — под общим с ним замком: проход, проверивший отметку за миг до
            # неё, иначе выключал автозапуск уже после того, как установщик его вернул (У1)
            with system.autostart_lock() as got:
                if not got or selfupdate.installer_running():
                    # идёт установщик: при возврате ниже 1.26.0 он уже вернул контейнеру автозапуск, а эта панель работает
                    # до конца возврата — выключила бы снова, и на старом выпуске контейнер после перезагрузки не поднялся (Т4)
                    return
                if st["settings"].get("on_stop") == "restore":
                    system.app_autostart_back()
                elif system.app_autostart_off(t.name):
                    self.event("info", Msg("ev.app_autostart", name=t.name))
        except Exception as e:  # noqa: BLE001 — сбой здесь не должен прерывать проход после новых правил
            log.warning("restart policy of %s: %s", getattr(t, "name", "?"), e)

    def _drop_hold(self, t: system.Target) -> None:
        """Убрать файл правил «до панели» (удаление панели): иначе сервер ставил бы их и без неё."""
        if getattr(t, "kind", None) == "router":
            for p in (routernet.ROUTER_HOLD, routernet.ROUTER_HOLD6):
                try:
                    os.unlink(t.host_path(p))
                except OSError:
                    pass
            t = t.server
        for name in (system.HOLD_NAME, system.HOLD6_NAME):
            try:
                os.unlink(t.host_path(os.path.join(os.path.dirname(t.conf_path), name.format(iface=t.iface))))
            except OSError:
                pass
        self._hold_key = None

    def restart_server(self, why: str = "server_restart") -> None:
        """Кнопка «Перезапустить сервер AWG» (why = engine — смена движка). Дальше всё применит reconcile: у
        контейнера сменится Target.key. До первого удачного прохода шапка говорит «Перезапуск…» (_settle)."""
        with self.lock:
            t = self.target
            if not t or not t.exists:
                raise system.SysError(Msg("srv.no_server"))
            s = system.server_of(t)
            if isinstance(s, system.AwgOff):
                # выключен: включает его только выключатель (С7); остановлен командой Docker — запускает человек (часть 1г)
                raise system.SysError(s.off_msg())
            if s.kind == "host" and not config.DRY_RUN:
                s.native(["systemctl", "enable", f"awg-quick@{s.iface}"], check=False, timeout=30)
            self.server_restart_at = clock()
            s.restart()
            self._settle = (why, clock())
            self._srv_down, self._srv_tries, self._srv_next, self._srv_held = None, 0, 0.0, None
            self.kernel_fallback = self.server_engine = None    # на хосте Target.key не меняется: модуль пробуем снова здесь
        self.trigger()
