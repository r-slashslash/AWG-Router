"""Движок: приводит сетевое пространство контейнера Amnezia к желаемому состоянию.

Каждые RECONCILE_INTERVAL секунд (и сразу после изменений в панели):
  * находит контейнер Amnezia (если он перезапустился — всё создаётся заново);
  * поднимает/гасит туннели awgrN к выходным серверам и программу выходов SOCKS5;
  * держит sniproxy.py для правил по доменам;
  * проверяет «живость» туннелей по рукопожатиям и переключает на резерв;
  * генерирует и атомарно применяет nftables, синхронизирует ip rule / маршруты.

Части класса Engine — по темам, в соседних модулях: tunnels (выходы), sox (программа выходов SOCKS5), routes (маршрутизация и nftables), sni
(правила по доменам), dns (DNS на сервере), server (сервер AWG и модуль ядра), speed (ограничения скорости), diag
(проверки по запросу); общее — common. Здесь — сам проход (reconcile), циклы, события и остановка.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import subprocess
import threading
import time

from .. import awgconf, awgserver, balance, config, domains, hostnet, inaddr, limits, lists, nftgen, protos, routernet, system
from ..i18n import Msg, msg_of
from ..store import TEXT_KINDS, Store
from ..traffic import Traffic
from ..users import ServerManager
from .addrs import AddrsMixin
from .common import DNS_PORT, LOG_DIR, RUN_DIR, HelperRT, UpRT, _sha, clock, log
from .diag import DiagMixin
from .dns import DnsMixin
from .inports import InPortsMixin
from .roads import RoadsMixin
from .routes import RoutesMixin
from .server import ServerMixin
from .sni import SniMixin
from .share import ShareMixin
from .sox import SoxMixin
from .spare import SpareMixin
from .speed import SpeedMixin
from .split import SplitMixin
from .tunnels import TunnelsMixin

HOST_FAST_TRIES, HOST_FAST_WAIT = 30, 20     # внешний IPv4: сначала 30 попыток раз в 20 секунд,
HOST_SLOW_WAIT = 600                        # потом раз в 10 минут, пока не найдётся;
HOST_RECHECK = 6 * 3600                     # найденный перепроверяем раз в 6 часов
SERVER_DOWN_AFTER = 600  # с: дольше сервер AWG не поднимается — в шапке уже не «Перезапуск…», а ошибка
SETTLE_SECS = 90         # с: после смены движка или перезапуска сервера из панели шапка ждёт первого удачного прохода
MEM_ALERT, MEM_OK = 90, 85   # % занятой памяти: выше — тревога, ниже — снова норма
CPU_ALERT, CPU_OK = 95, 80   # % загрузки процессора
RES_ALERT_SECS = 300     # с: столько значение должно держаться выше порога, чтобы стать тревогой
WMEM_MIN = 16 << 20      # байт: net.core.wmem_max, которое панель советует поднять в LXC (wmem_msg), если nft не назвал больше
HOST_NAT_EVERY = 60      # с: режим хоста — пересылка и NAT из PostUp серверов проверяются и без сброса таблицы панели


def wmem_msg(err: str) -> Msg | None:
    """Отказ nft по размеру (Ж3 проверки Ж): без CAP_NET_ADMIN в начальном пространстве имён (Docker в
    непривилегированном LXC) netlink берёт за раз не больше net.core.wmem_max хоста — по умолчанию 212 992 байта, а таблица
    панели со списком России (12 302 сети) больше. nft пишет «Message too long» (musl — «too large») и «Please, rise
    /proc/sys/net/core/wmem_max on the host namespace. Hint: N bytes»; по-английски и без слова, где это делать. → текст,
    что сделать на хосте (значение — не меньше подсказки nft и WMEM_MIN, с запасом на рост списков), или None. Делить
    таблицу на части нельзя: правила постояли бы без списков (путь мимо выхода)."""
    if "Message too l" not in err and "wmem_max" not in err:
        return None
    need = WMEM_MIN
    hint = err.rsplit("Hint:", 1)[1].split()[0] if "Hint:" in err else ""
    if hint.isdigit():
        need = max(need, -(-int(hint) // (1 << 20)) << 20)           # вверх до целых МБ
    return Msg("err.nft_wmem", cmd=f"sysctl -w net.core.wmem_max={need}",
               keep=f"echo net.core.wmem_max={need} > /etc/sysctl.d/90-awg-router.conf")


class Engine(TunnelsMixin, SoxMixin, ShareMixin, RoadsMixin, SpareMixin, RoutesMixin, SniMixin, DnsMixin, ServerMixin, SpeedMixin, SplitMixin, DiagMixin, AddrsMixin, InPortsMixin):
    def __init__(self, store: Store):
        self.store = store
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.stop_ev = threading.Event()
        self.target: system.Target | None = None
        self.target_error = Msg("sys.not_checked")
        self.rt: dict[str, UpRT] = {}
        self.health: dict[str, dict] = {}
        self.clients: list[dict] = []
        self.socks_seen: dict[str, int] = {}    # пользователь SOCKS5 (ключ) → когда был подключён (_socks_ask_seen; этап 3.2, часть 5)
        self.applied_hash: str | None = None
        self._hold_key: tuple | None = None      # с чем записан файл правил «до панели» (_save_hold)
        self._hold_ok: dict[str, bool] = {}      # контейнер сервера сам ставит эти правила при запуске
        self._hold_unknown: str | None = None    # цель, о которой «свой ли контейнер» узнать не вышло (упал под проходом)
        self._sniff_slots: dict[tuple, int] = {}  # номера меток sniproxy.py у политик (nftgen.sniff_marks)
        self.ruleset: str = ""
        self.last_apply: float | None = None
        self.last_error: str | None = None
        self.last_reconcile: float | None = None
        self.events: list[dict] = []
        self.notifier = None          # notify.Notifier, задаёт app/panel.py
        self.traffic = Traffic()
        # учёт трафика по выходам (таблица nftables awgr_acct): ok | off | None (ещё не было)
        self.acct_state: str | None = None
        self.acct_error: str | None = None
        self._acct_key: str | None = None      # для какой цели таблица проверена
        self._acct_retry = 0.0
        self.matcher = lists.Matcher()
        self._list_cache: dict[str, tuple[float, list[str]]] = {}
        self.lists_busy: set[str] = set()          # списки, которые сейчас скачиваются по кнопке (refresh_lists_bg)
        self._parsed: dict[str, awgconf.UpstreamConf] = {}
        self._fake = system.DemoTarget() if config.DRY_RUN else None
        self.public_v4: str | None = None      # внешний IPv4, найденный проверкой «напрямую»
        self.public_v4_state = "pending"        # pending — ещё ищем, ok — найден, failed — не нашли
        self.public_cc: str | None = None       # страна сервера по той же проверке (местный DNS «напрямую»)
        self.srv = ServerManager(self)
        self._runtime_checked = False
        self._masking_checked = None     # Target.key, на котором уже проверен старый I1
        self._srv_down: float | None = None   # с какого момента нет интерфейса сервера (_watch_server)
        self._wg_down: float | None = None    # то же у входа WireGuard (_watch_wg; этап 2.2)
        self._wg_tries, self._wg_next = 0, 0.0
        self.server_restart_at: float | None = None   # перезапуск сервера (кнопка, автоперезапуск): до его интерфейса
        self._quic_nft: bool | None = None       # ядро принимает очередь QUIC (None — ещё не пробовали)
        # учёт трафика по правилам (1.24.0): ядро цели умеет метки соединений (None — ещё не пробовали, _probe_labels);
        # _qlab_key — цель, где уже стоит набор с цепочкой q_lab: только тогда sniproxy.py пишет номер правила в вердикт QUIC
        self._labels: bool | None = True if config.DRY_RUN else None
        self._labels_key = None
        self._qlab_key = None
        # ограничение скорости правил (1.24.0): _rlim_ok — ядро приняло «limit» (False — отказало, None — ещё не было);
        # _rlim_key — цель, где уже стоит набор с цепочкой rl_lab: только тогда sniproxy.py пишет номер ограничения в
        # метки своих сокетов (без неё метка выхода с этими битами не совпала бы с ip rule); _rlim_ids — номера правил
        self._rlim_ok: bool | None = None
        self._rlim_key = None
        self._rlim_ids: dict[str, int] = {}
        self.racct_state: str | None = None      # учёт по правилам: ok | off | None (ещё не было)
        self._quic_key = None                    # для какой цели это известно
        self.switching = False                         # идёт ручная смена движка (switch_engine)
        # смена движка или перезапуск сервера из панели: (что, когда) — до первого удачного прохода с поднятым
        # интерфейсом шапка говорит «Смена движка…» / «Перезапуск…», а не «Ошибка» (phase)
        self._settle: tuple[str, float] | None = None
        self._srv_up = True                            # интерфейс сервера был на месте в этом проходе (_watch_server)
        self._srv_tries = 0
        self._srv_next = 0.0
        self._srv_held: int | None = None              # порт сервера на хосте, занятый другой программой (сказано о нём — один раз)
        self._listed = False                           # клиентов панель прочитала хоть раз с запуска: до этого правил не менять (Я6а.12)
        self._unread = False                           # …и ждала этого: первый удачный список — как новая цель (fresh)
        self._list_fail: str | None = None             # почему клиенты не прочитались (сказано — один раз)
        self.servers: dict[str, str] = {}              # что работает после последнего прохода (note_servers)
        self._down_since: dict[str, float] = {}        # что не работает и с какого времени
        self._res: dict[str, dict] = {}       # тревоги по памяти и процессору (_watch_resources)
        self.kernel_fallback: dict | None = None   # модуль ядра не запустил выход: {"error", "at"}
        self.server_engine: str | None = None      # чем работает сервер AWG: kernel | go | None
        self.in_server_ports: dict[str, int] = {}  # порты серверов VPN, как их видел проход (_sync_in; этап 4)
        self._srv_engine_at: tuple = ("", 0.0)     # (Target.key, когда смотрели)
        self._srv_iface = True                     # интерфейс сервера был на месте, когда смотрели его тип
        self._pre: dict[str, str] = {}             # имена Endpoint, разобранные заранее в этом проходе
        self._pre_failed: set[str] = set()         # имена, которые заранее разобрать не удалось
        self.module_warn: str | None = None        # загружен модуль старше KERNEL_MIN, а конфиг 3.1
        self._module_warned: tuple | None = None
        self._modinfo: tuple = (0.0, "")              # (когда, версия) от modinfo хоста
        self.domain_matcher = domains.Matcher()
        self.sni: HelperRT | None = None
        self.sni_state: dict | None = None      # для интерфейса: state, listen, error
        self._sni_retry = 0.0
        self.strict_on = False                  # действует блок «правила по доменам не работают»
        self.dns: HelperRT | None = None        # dnsproxy.py — DNS панели для клиентов
        self.dns_state: dict | None = None      # для интерфейса: state, listen, error
        self._dns_retry = 0.0                    # когда запускали программу DNS (пауза после падения)
        self._socks_res: dict[str, dict] = {}   # uid → результат последней проверки прокси
        self._socks_busy: set[str] = set()
        self._beyond_res: dict[str, dict] = {}  # uid → неудач подряд у проверки за туннелем выхода AWG (Л3.11)
        self._beyond_busy: set[str] = set()
        self._rr_busy: set[str] = set()          # выходы, у которых сейчас заново разбирается имя
        self._up_fail: dict[str, dict] = {}     # uid → {"n", "next", "sig", "err"}: неудачные запуски
        self.balancer = balance.Balancer()      # скорости выходов и распределение клиентов
        self.bal: dict[str, str] = {}           # балансировка: ключ → id выхода (пусто — выключена); у устройств клиента — один
        self.bal_new: str | None = None         # выход для нового клиента (ещё не в self.bal)
        self.bal_nums: set[int] = set()         # номера рабочих выходов балансировок «По умолчанию» — всех протоколов
        # у каждой записи «По умолчанию» (protos.routes) своя балансировка (этап 3.1, часть 2): {протокол: {"new", "nums",
        # "members"}} и расчёт остальных, кроме AmneziaWG (self.balancer)
        self.bal_by: dict[str, dict] = {}
        self._bals: dict[str, balance.Balancer] = {}
        # свои балансировки клиентов (#93): {клиент: Balancer}, {ключ: id выхода}, номера рабочих выходов
        self._own_bals: dict[str, balance.Balancer] = {}
        self.own_bal: dict[str, str] = {}
        self.own_nums: set[int] = set()
        # балансировка в правилах (1.24.0): {ключ группы: Balancer}, {группа: {ключ: id выхода}}, {группа: выход нового}
        self.rbal: dict = {}
        self.rbal_plan: dict[str, dict[str, str]] = {}
        self.rbal_new: dict[str, str | None] = {}
        self.rbal_nums: set[int] = set()
        self.shape_state: dict | None = None    # ограничение скорости: {"state": on | error, "error"}
        self._shape: dict[str, str] = {}        # интерфейс → хеш применённой очереди; "ing:<if>" → ifb
        self._shape_key: str | None = None      # цель, на которой уже убрано всё лишнее
        self._shape_retry = 0.0
        os.makedirs(RUN_DIR, exist_ok=True)
        os.makedirs(LOG_DIR, exist_ok=True)

    # ------------------------------------------------------------------ util
    def event(self, level: str, msg: Msg) -> None:
        log.log(logging.WARNING if level != "info" else logging.INFO, "%s", msg)
        self.events.append({"t": time.time(), "level": level, "msg": msg})
        self.events[:] = self.events[-100:]
        if self.notifier:
            self.notifier.engine_event(msg)

    def tell(self) -> None:
        """Сказать один раз то, что записало исправление состояния (state["tell"]: [[событие, параметры], …]; store.Store):
        в журнал панели и в Telegram. Сказано — убрать."""
        todo = self.store.peek(lambda st: [(str(k), dict(p)) for k, p in st.get("tell") or ()])
        if not todo:
            return
        for key, p in todo:
            self.event("warn", Msg(key, **p))
        try:
            self.store.mutate(lambda st: st.pop("tell", None))
        except OSError as e:            # диск полон: панель запускается и так; сказанное этот запуск не повторит
            log.warning("what to tell once: %s", e)
            with self.store.lock:
                self.store.state.pop("tell", None)

    def restore_cut(self) -> None:
        """Запуск панели: прошлое восстановление из копии оборвалось между настройками и файлами серверов (Ч2а4.02) — сказать
        один раз: правила и выходы — уже из копии, а ключ и клиенты серверов — прежние."""
        if self.store.restore_left():
            self.event("error", Msg("ev.restore_cut", error=Msg("bk.cut_stopped")))
            self.store.restoring(False)

    @property
    def led(self) -> list[dict]:
        """Клиенты, которых ведут правила: все, кроме записанных на выключенных WireGuard и SOCKS5 (srv_off; этап 3.2, часть 4). Списку,
        срокам и копиям нужны и те (self.clients), а правилам, DNS, учёту, балансировке и очередям — никогда: подсети выключенного сервера в
        правилах нет, и его адрес, совпавший с адресом клиента другого протокола, отдал бы тому чужой выход."""
        return [c for c in self.clients if not c.get("srv_off")]

    def trigger(self) -> None:
        """Пройти как можно скорее (не ждать RECONCILE_INTERVAL)."""
        self.wake.set()

    def start(self) -> None:
        threading.Thread(target=self._loop, name="reconcile", daemon=True).start()
        threading.Thread(target=self._lists_loop, name="lists", daemon=True).start()
        threading.Thread(target=self._detect_host, name="public-ip", daemon=True).start()
        threading.Thread(target=self._watch_addrs, name="addresses", daemon=True).start()    # адреса сервера (1.25.0)
        threading.Thread(target=self._watch_sni, name="sni-watch", daemon=True).start()
        threading.Thread(target=self._watch_share, name="rule-shares", daemon=True).start()
        if not config.DRY_RUN:
            threading.Thread(target=self._watch_connecting, name="exit-connecting", daemon=True).start()
            threading.Thread(target=self._watch_spare, name="exit-spare", daemon=True).start()     # запасные адреса выходов (#70)
        if not config.DRY_RUN and os.path.exists(config.DOCKER_SOCK):
            threading.Thread(target=self._docker_events, name="docker-events", daemon=True).start()

    def _docker_events(self) -> None:
        """Контейнер сервера AWG запустился (перезапуск Docker, сбой, кто-то сделал docker restart) — проход
        сразу, а не через RECONCILE_INTERVAL: в новой сети контейнера правил панели нет, и до прохода клиенты
        шли бы мимо выходов напрямую. Первые правила этот проход ставит до запуска туннелей (_hold_rules)."""
        def on_start(name: str) -> None:
            t = self.target
            names = {t.name, system.server_of(t).name, config.ROUTER_NAME, config.WG_NAME} \
                if t is not None and t.kind != "host" else set()
            names.add(config.SOCKS_NAME)    # вход SOCKS5 — в обоих режимах: порт ему отдаёт только проход (Ч2а2.02)
            if name in names or name.startswith("amnezia-awg"):
                self.wake.set()
            self.docker_started()           # сети Docker сервера (Т8)
        pause = 5
        while not self.stop_ev.is_set():
            t0 = time.time()
            try:
                system.docker_events(on_start)
            except Exception as e:  # noqa: BLE001  — Docker перезапускается; без событий всё работает по-старому
                log.debug("docker events: %s", e)
            pause = 5 if time.time() - t0 > 60 else min(pause * 2, 300)
            self.stop_ev.wait(pause)

    def _detect_host(self) -> None:
        """Внешний IPv4 сервера: показывается на вкладке «Сервер» и в боте и становится внешним
        адресом, если его не задали. Сначала частые попытки, потом — реже, но не сдаёмся (раньше
        после 30 неудач адрес не искался до перезапуска панели). Найденный адрес перепроверяем:
        у VPS он может смениться."""
        tries = 0
        while not self.stop_ev.is_set():
            if self.target and self.target.exists:
                tries += 1
                ip = None
                try:
                    r = self.probe("direct@system")     # адрес системы, даже если основной исходящий — другой (П51)
                    ip = r.get("ip") if r.get("ok") else None
                    cc = r.get("cc") if r.get("ok") else None
                    if isinstance(cc, str) and len(cc) == 2 and cc.isalpha() and cc.upper() != getattr(self, "public_cc", None):
                        self.public_cc = cc.upper()
                        self.trigger()          # запасной местный DNS пути «напрямую» зависит от страны
                    # только IPv4: адрес идёт во «Внешний адрес сервера» и в конфиги клиентов
                    ip = str(ipaddress.IPv4Address(str(ip).strip())) if ip else None
                except Exception:  # noqa: BLE001  — в том числе не адрес (ValueError)
                    ip = None
                wait = HOST_FAST_WAIT if tries < HOST_FAST_TRIES else HOST_SLOW_WAIT
                if ip:
                    self.public_v4, self.public_v4_state = ip, "ok"
                    try:
                        if not self.srv.public_host(self.store.snapshot()):
                            def _first(st, ip=ip):
                                st["settings"].setdefault("public_host", ip)
                                Store.split_hosts(st)       # и входящий адрес клиентов — явно (1.25.0)
                            self.store.mutate(_first)
                    except Exception:  # noqa: BLE001 — нет места на диске и т. п.: поток не должен умереть (П52)
                        log.exception("public address")
                    # страна не узналась (ответил только ifconfig.me) — спросить снова через 10 минут, а не через
                    # 6 часов: без неё нет местного DNS пути «напрямую», когда шифрованный не проходит
                    tries, wait = 0, HOST_RECHECK if getattr(self, "public_cc", None) else HOST_SLOW_WAIT
                elif self.public_v4:
                    wait = HOST_SLOW_WAIT       # перепроверка не прошла — оставляем прежний адрес
                elif tries >= HOST_FAST_TRIES:
                    self.public_v4_state = "failed"
            else:
                wait = HOST_FAST_WAIT             # сервера AWG пока нет — ждём его
            self.stop_ev.wait(wait)

    def _loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                self.reconcile()
            except Exception as e:  # noqa: BLE001
                self.last_error = msg_of(e)
                log.exception("reconcile")
            try:
                self.note_servers()
            except Exception:  # noqa: BLE001
                log.exception("servers")
            self.wake.wait(config.RECONCILE_INTERVAL)
            self.wake.clear()

    def _lists_loop(self) -> None:
        time.sleep(2)
        try:
            self._rebuild_empty_texts()
        except Exception:  # noqa: BLE001
            log.exception("lists")
        while not self.stop_ev.is_set():
            try:
                self.refresh_lists(only_due=True)
            except Exception:  # noqa: BLE001
                log.exception("lists")
            self.stop_ev.wait(300)

    # ---------------------------------------------------------------- lists
    def refresh_lists(self, only_due: bool = True, ids: list[str] | None = None) -> None:
        st = self.store.snapshot()
        period = float(st["settings"].get("list_update_hours", 24)) * 3600
        changed = False
        for l in st["lists"]:
            if ids is not None and l["id"] not in ids:
                continue
            if only_due:
                if l["kind"] == "manual" and l.get("updated"):
                    continue
                age = time.time() - (l.get("updated") or 0)
                since_check = time.time() - (l.get("checked") or 0)
                # файл списка доменов — свой (domains.path_for): с файлом списка сетей его не было никогда, и
                # списки доменов по ссылкам скачивались заново на каждом круге (раз в 5 минут), а не раз в сутки
                path = domains.path_for(l["id"]) if l["kind"] == "domains" else lists.path_for(l["id"])
                if age < period and os.path.exists(path):
                    continue
                if l.get("error") and since_check < 900:
                    continue
            if l["kind"] in TEXT_KINDS:          # текст ручного списка — в своём файле (Store.list_text)
                l = {**l, "source": self.store.list_text(l["id"])}
            res = lists.refresh(l)
            if res.get("error"):
                self.event("warn", Msg("ev.list_failed", list=l["id"],
                                       error=Msg(res["error"]["$t"], **res["error"]["p"])))
            if res.get("updated"):          # файл записан (и тогда, когда одна из ссылок не скачалась)
                changed = True

            def upd(s, lid=l["id"], res=res):
                x = Store.lst(s, lid)
                if x:
                    x.update(res)
            self.store.mutate(upd)
        if changed:
            self.trigger()

    def _rebuild_empty_texts(self) -> None:
        """Список, набранный руками, с текстом, а собранный из него файл пуст или его нет — собрать заново; и собранный до 1.27.0 (нет
        «unread») — один раз: строка «netflix.com, hulu.com» тогда пропадала молча. Пустой файл
        бывает после возврата с 1.20.0: она видит такие списки пустыми (текст — в data/texts), и её «Обновить»
        переписывала собранный файл пустым; 1.21.0 сама ручные списки не пересобирает, и правила так и
        оставались без адресов."""
        st = self.store.snapshot()
        ids = []
        for l in st["lists"]:
            if l["kind"] == "manual":
                built = lists.load_cidrs(l["id"])
            elif l["kind"] == "domains" and not domains.split_source(self.store.list_text(l["id"]))[0]:
                built = domains.load(l["id"])           # со ссылками он и так скачивается заново раз в сутки
            else:
                continue
            if (not built or "unread" not in l) and self.store.list_text(l["id"]).strip():
                ids.append(l["id"])
        if ids:
            self.refresh_lists(False, ids)

    def refresh_lists_bg(self, ids: list[str]) -> None:
        """Скачать списки в фоне (сохранение и кнопка «Обновить» в панели): запрос не ждёт скачивания,
        которое может идти минуты. Пока идёт, список в /api/state помечен busy."""
        ids = [i for i in ids if i not in self.lists_busy]
        if not ids:
            return
        self.lists_busy.update(ids)

        def run():
            try:
                self.refresh_lists(False, ids)
            except Exception:  # noqa: BLE001
                log.exception("lists")
            finally:
                self.lists_busy.difference_update(ids)
        threading.Thread(target=run, name="lists-now", daemon=True).start()

    def _cidrs(self, lid: str) -> list[str]:
        p = lists.path_for(lid)
        try:
            m = os.path.getmtime(p)
        except OSError:
            return []
        c = self._list_cache.get(lid)
        if c and c[0] == m:
            return c[1]
        v = lists.load_cidrs(lid)
        self._list_cache[lid] = (m, v)
        return v

    # ----------------------------------------------------------- upstreams
    PARSED_MAX = 256       # разобранных конфигов в кэше; больше — кэш начинается заново

    def phase(self) -> str | None:
        """Что панель сейчас делает — для шапки (в браузере): engine — ручная смена движка; server_restart —
        сервер AWG перезапускается (кнопка, автоперезапуск, интерфейс пропал и панель его ждёт); server_down —
        не поднимается дольше SERVER_DOWN_AFTER; starting — панель запущена, а первый проход ещё не применил
        правила, туннели и sniproxy (если проход упал — это уже ошибка, last_error); None — ничего.
        После смены движка и перезапуска сервера из панели (_settle) — engine / server_restart до первого удачного
        прохода с поднятым интерфейсом, но не дольше SETTLE_SECS: проходы, пока сервер поднимается на новом
        движке, могут падать (около 30 с «Ошибки» в шапке, владелец 2026-11-19), а это не поломка."""
        now = clock()
        settle = getattr(self, "_settle", None)
        if settle and now - settle[1] >= SETTLE_SECS:
            settle = None                 # так и не заработал — дальше шапка показывает то, что есть (ошибку)
        if self.switching or (settle and settle[0] == "engine"):
            return "engine"
        since = self._srv_down if self._srv_down is not None else self.server_restart_at
        if since is not None:
            return "server_restart" if now - since < SERVER_DOWN_AFTER else "server_down"
        if settle:
            return "server_restart"
        if self.last_reconcile is None and self.last_error is None:
            return "starting"
        return None

    def _watch_resources(self) -> None:
        """Память или процессор сервера держатся выше порога RES_ALERT_SECS — одно событие (и уведомление
        «Ресурсы сервера»), вернулись ниже MEM_OK / CPU_OK — второе. Нехватка памяти — частая причина
        падения туннелей: ядро завершает amneziawg-go."""
        if config.DRY_RUN:
            return
        mem = hostnet.memory()
        vals = {"mem": (100 * mem[0] / mem[1]) if mem and mem[1] else None, "cpu": hostnet.cpu.percent()}
        now = time.time()
        for kind, (hi, lo) in (("mem", (MEM_ALERT, MEM_OK)), ("cpu", (CPU_ALERT, CPU_OK))):
            v = vals[kind]
            if v is None:
                continue
            s = self._res.setdefault(kind, {"since": None, "alert": False})
            if v >= hi:
                s["since"] = s["since"] or now
                if not s["alert"] and now - s["since"] >= RES_ALERT_SECS:
                    s["alert"] = True
                    self.event("warn", Msg(f"ev.{kind}_high", pct=round(v), min=RES_ALERT_SECS // 60))
            else:
                s["since"] = None
                if s["alert"] and v < lo:
                    s["alert"] = False
                    self.event("info", Msg(f"ev.{kind}_ok", pct=round(v)))

    def _host_nat_back(self, t) -> None:
        """Сброс правил на хосте стёр и NAT сервера AWG из его PostUp (iptables-nft): «Напрямую» не работало у всех
        клиентов, пока сервер не перезапустят (Л1.05). Чего нет — поставить заново (проверка `-C`, затем как в PostUp)."""
        try:
            rules = awgserver.hook_rules(awgserver.parse(t.read_file(t.conf_path) or ""), t.iface)
            if not rules:
                return
            # оболочка, как у awg-quick (адрес WAN в NAT панели — подстановкой); строки — из PostUp, который она и так
            # выполняет от root при каждом запуске (из копии PostUp не берётся: safe_hooks). Каждая — своей (system.rule_cmd)
            script = "\n".join(f"if ! {system.rule_cmd(chk)}; then {system.rule_cmd(add)} && echo AWGR_BACK; fi" for add, chk in rules)
            back = t.native(["bash", "-c", script], check=False, timeout=30).stdout.count("AWGR_BACK")
        except Exception:  # noqa: BLE001
            log.exception("host NAT after a flush")
            return
        if back:
            self.event("warn", Msg("ev.host_nat_back", n=back))

    def _host_nat_watch(self, t) -> None:
        """Режим хоста: пересылку и NAT из PostUp серверов стирает и сброс одних правил iptables (`iptables -F`,
        `iptables -t nat -F`, чужой скрипт файрвола), а таблица панели при этом на месте — проход этого не видел (проверял
        только после сброса всех правил, Л1.05). Docker ставит пересылке DROP: клиенты обоих серверов без интернета — и
        «Напрямую», и через выходы, — пока службы не перезапустят (этап 2.2, часть 3б, сетевая проверка). Раз в
        HOST_NAT_EVERY — та же проверка `-C` у поднятых серверов (не пока служба запускается: её PostUp ещё идёт, У3)."""
        now = clock()
        if now < getattr(self, "_nat_watch_at", 0.0):
            return
        self._nat_watch_at = now + HOST_NAT_EVERY
        for s in (t, getattr(t, "wg", None)):
            try:
                if s is not None and s.is_up() and not s.starting():
                    self._host_nat_back(s)
            except Exception:  # noqa: BLE001
                log.exception("host NAT check")
        # разрешения INPUT для посредника, DNS на сервере и программы выходов стирает тот же сброс — и пока файрвола нет, этого не видно:
        # включили ufw потом — у всех пропадали имена сайтов, а панель оставалась зелёной (Я1б.13)
        back = self._input_rules_follow(t, again=True)
        if back:
            self.event("warn", Msg("ev.host_nat_back", n=back))
        # вход SOCKS5 на хосте (этап 2.4, часть 3в2): его пересылка и NAT — не PostUp службы, а панели (_socks_host_up) —
        # тем же взглядом, пока его кабель лежит
        if getattr(t, "socks", None) is not None and getattr(t, "socks_net", None) and \
                getattr(self, "_socks_hooks_key", None):
            from .. import socksbox
            try:
                back = socksbox.hooks_on(t.native, t.socks_net)
                if back:
                    self.event("warn", Msg("ev.host_nat_back", n=back))
            except Exception:  # noqa: BLE001
                log.exception("host NAT check of the SOCKS5 input")

    def _watch_forwarding(self, st: dict) -> None:
        """Пересылка пакетов на хосте — каждый проход (Я1б.05): раньше панель ставила её только новой цели, и выключенная потом оставляла
        всех без интернета с зелёной шапкой. Выключены все протоколы — не трогать: пересылать нечего. Сказать — один раз на каждое
        выключение; включить нельзя — серверы «не работают» (servers_now) и причина."""
        got = hostnet.forwarding() if any(protos.is_on(st, p) for p in protos.PROTOS) else None
        if got == "":
            self.event("warn", Msg("ev.forward_back"))
        elif got and got != getattr(self, "_no_forward", None):
            self.event("error", Msg("ev.forward_off", error=got))
        self._no_forward = got or None

    def _rules_note(self, t) -> None:
        """Правила панели на хосте стоят — отметка для службы сервера (system.RULES_MARK): без неё там, где nft хоста нет или он не
        работает, сервер не запустился бы и при панели (Я1б.04). Один раз за запуск панели: /run переживает её, а не перезагрузку."""
        if t.kind != "host" or config.DRY_RUN or getattr(self, "_rules_noted", False):
            return
        try:
            t.write_file(system.RULES_MARK, "", 0o644)
            self._rules_noted = True
        except OSError as e:
            log.warning("%s: %s", system.RULES_MARK, e)

    def _rules_unnote(self, t) -> None:
        """Правил панели на хосте больше нет (teardown) — и отметки о них."""
        self._rules_noted = False
        if t.kind == "host" and not config.DRY_RUN:
            try:
                os.unlink(t.host_path(system.RULES_MARK))
            except OSError:
                pass

    def reconcile(self) -> None:
        try:
            self._watch_resources()
        except Exception:  # noqa: BLE001  — тревога по ресурсам не должна мешать применению правил
            log.exception("resources")
        if not config.DRY_RUN and not getattr(self, "_ct_ok", False):
            self._ct_ok = hostnet.conntrack_room()      # один раз за запуск, когда таблица соединений ядра уже есть (Ч1а.11)
        with self.lock:
            self._drop_upto = getattr(self, "_drop_gen", 0)     # раньше снимка: эти смены пути в нём уже есть (_run_drops)
            self._st_rev = self.store.rev       # тоже раньше: правка между ними — следующему проходу, а не «уже записана» (_save_hold)
            st = self.store.snapshot()
            if not config.DRY_RUN:
                self._watch_forwarding(st)
            self._pol_memo = None
            try:
                # выключатель AmneziaWG (этап 2.3, часть 1б): выключен — цель без его работающего сервера (system.AwgOff)
                t = self._fake if config.DRY_RUN else \
                    system.discover(awg_on=self.awg_on(st), missing_ok=True, live=self._router_lives())
                while system.recovered:     # прерванная смена порта или обновление: контейнер вернули (system.py)
                    self.event("warn", Msg("ev.container_recovered", name=system.recovered.pop(0)))
                while system.undone:        # смена порта оборвалась до остановки: прежний конфиг и автозапуск
                    self.event("warn", Msg("ev.port_change_undone", name=system.undone.pop(0)))
            except Exception as e:  # noqa: BLE001
                # контейнер AmneziaWG упал только что, а цель жива: Docker поднимет его за секунды — выходы клиентов WireGuard и
                # SOCKS5 из-за этого не останавливать; не поднимет — цель без него (system.awg_down, Ш3.10)
                if isinstance(e, system.AwgFalling) or self._docker_silent(e):
                    self._helpers_back()
                    return
                if self.target is not None:
                    self.event("error", Msg("ev.target_lost", error=msg_of(e)))
                self.target_error = msg_of(e)
                self._stop_all()
                self.target = None
                self.applied_hash = None
                return
            self._docker_quiet = False
            if isinstance(t, system.HostTarget) and not config.DRY_RUN:
                init_port = system.init_port(t.exists)      # новая установка на хосте: сервер панель делает сама — один раз
                if not t.exists and not init_port and self._others_wanted(st):
                    # сервера AmneziaWG на хосте нет, а WireGuard или SOCKS5 есть: проход идёт с ними, их выключатели
                    # действуют (Ч2а2.01). awg0 в правилах — закрыт, как у выключенного
                    t.awg_off_srv, t.exists = system.awg_off_host(t), True
                if not self._runtime_checked and t.exists:
                    try:
                        system.install_host_runtime(t)
                    except Exception as e:  # noqa: BLE001
                        self.event("warn", Msg("ev.runtime_failed", error=msg_of(e)))
                    self._runtime_checked = True
                if not t.exists and init_port:
                    self.target = t
                    self.srv.init_host(init_port, config.AWG_INIT_SUBNET, auto=True)
                    system.init_port(True)
                    self._runtime_checked = True
            if not t.exists:
                self.target = t
                self.target_error = Msg("sys.host_no_server")
                self.clients = []
                return
            # выключатель AmneziaWG (этап 2.3, часть 1б; Р3, С7): выключен — его вход или служба остановлены и без
            # автозапуска (запущенный руками — снова), его клиентов правила этого прохода не пропускают никуда
            try:
                self._sync_awg_switch(t, st)
            except Exception:  # noqa: BLE001
                log.exception("AmneziaWG switch")
            # вход WireGuard (этап 2.2): маршрутизатор работает — вход на месте; его подсеть — в правила этого же прохода
            try:
                self._sync_wg_input(t, st)
            except Exception:  # noqa: BLE001
                log.exception("WireGuard input")
            # вход SOCKS5 (этап 2.4, часть 3б): по умолчанию выключен; включён — на месте, его подсеть — в правила прохода
            try:
                self._sync_socks_input(t, st)
            except Exception:  # noqa: BLE001
                log.exception("SOCKS5 input")
            if self._watch_server(t):
                # сервер только что перезапущен: у контейнера новый PID, а интерфейс поднимается не сразу —
                # этот проход не применяет ничего к старой цели, следующий (RECONCILE_INTERVAL) найдёт новую
                self.applied_hash = None
                return
            try:
                self._watch_engine(t)
                self._watch_module()
            except Exception:  # noqa: BLE001
                log.exception("engine check")
            srv = system.server_of(t)
            # контейнера AmneziaWG нет или он не запускается, а его выключатель «включён»: остальное работает, но «ошибки нет» —
            # неправда
            self.target_error = srv.off_msg() if self.awg_on(st) and isinstance(srv, system.AwgOff) \
                and (srv.missing or srv.down is not None) else None
            if self.notifier and self.target_error is None:
                self.notifier.target_ok()
            fresh = self.target is None or self.target.key != t.key or not self.target.exists
            if fresh:
                if self.target is not None and self.target.exists:
                    self.event("warn", Msg("ev.target_restarted"))
                self._stop_all()
                self._stop_sni()
                self._stop_dns()
                # остановили сами (новая цель), а не упали: запустить сразу, без паузы после падения (60 с). Иначе после
                # перезапуска сервера в первую минуту работы посредника правила по доменам до минуты не действовали
                # (сайты из них — по правилам по адресам, с «Напрямую» — мимо выхода), а DNS на сервере молчал (проверка З)
                self._sni_retry, self._dns_retry = 0.0, 0.0
                self.target = t
                self.applied_hash = None
                self._shape = {}
                self._addr_live, self._addr_routes, self._addr_nets = {}, None, None   # в новой сети путей адресов нет
                self._sysctl(t)
            elif t.kind == "router":
                # режим контейнера (1.27.0): ключ цели — маршрутизатора, а вход (сервер) мог перезапуститься или смениться,
                # и интерфейс связи — тоже (пара veth заново, переход между видами связи). Всё о сервере вне прохода
                # (клиенты, конфиг, перезапуск, копия — engine.target) — к тому, что есть сейчас, а не к прежнему PID
                self.target = t
            elif t.kind == "host":
                self._follow_host(t)

            if self._masking_checked != t.key:
                self._masking_checked = t.key
                try:
                    self.srv.upgrade_masking(t)
                except Exception:  # noqa: BLE001
                    log.exception("masking upgrade")
            listed, failed = False, None
            try:
                self.clients = self.srv.list_clients(t)
                listed, self._list_fail = True, None
            except Exception as e:  # noqa: BLE001
                if system.server_of(t).gone():
                    log.info("clients: %s — its container was restarted meanwhile", e)      # список прежний, проход — снова (_input_gone)
                else:
                    failed = Msg("ev.clients_failed", error=msg_of(e))
                    if self._list_fail != str(e):       # одна строка на причину: каждые 10 с она вытесняла из «Событий» всё остальное
                        self._list_fail = str(e)
                        self.event("warn", failed)
                try:
                    # личные настройки клиентов (свой выход, «Блокировать», сроки и лимиты) — по конфигу сервера, без
                    # имён: с пустым списком после перезапуска панели клиент со своим выходом шёл бы напрямую (Л10.07)
                    self.clients = self.srv.list_clients(t, names=False)
                    listed = True
                except Exception:  # noqa: BLE001
                    pass                        # и конфиг не читается — прежний список
            if listed:
                fresh = fresh or self._unread           # правила «до туннелей» ждали списка — ставятся с ним, как новой цели
                self._listed, self._unread = True, False
            elif not self._listed:
                # прежнего списка нет — панель только что запущена: с пустым встали бы правила без «Блокировать» и своих выходов, и все
                # шли бы «По умолчанию», хоть и напрямую (Я6а.12). Остаются те, что стоят, — прежней панели или «до панели»; в новой
                # сети адреса готовности нет — закрыто
                self._unread = True
                self.target_error = self.target_error or failed         # сервер лежит, и причина известна, — она важнее
                return
            if fresh:
                # в новой сети сервера правил панели нет: ставим их сразу, как только известны клиенты
                # (их личные правила), — до учёта трафика, лимитов и запуска туннелей. Сервер в контейнере
                # приложения AmneziaVPN сам их не ставит, и всё это время клиенты шли бы мимо выходов
                if self._hold_rules(t, st):
                    self._router_ready(t)   # режим контейнера: адрес готовности — только после правил (routernet)
                    try:
                        self._router_new(t)     # новый маршрутизатор: соединения, начатые до его правил, — заново (Ф1-02)
                    except Exception:  # noqa: BLE001
                        log.exception("router records")
                try:
                    self._sync_v6(t)        # IPv6 клиентов — сразу, а не в конце прохода (П11 полной проверки 1.25.0)
                except Exception:  # noqa: BLE001
                    log.exception("ipv6 table")
            # страж во входе (режим контейнера): вход перезапущен — стража заново; ворота порта контейнера, поставленного
            # не панелью, — открыть только после него (О1). На хосте и в демо — только ворота (правила уже стоят)
            try:
                self._sync_guard(t, st)
            except Exception:  # noqa: BLE001
                log.exception("guard of the input")
            try:
                self._sync_outguard(t)          # хост: адрес клиента из сетей маршрутизатора наружу — никогда (Ф1-02)
            except Exception:  # noqa: BLE001
                log.exception("host guard of the router")
            if self._labels_key != t.key:            # другое ядро (новая цель) — проверить заново
                self._labels_key, self._qlab_key, self._rlim_key, self._rlim_ok = t.key, None, None, None
                self._labels = True if config.DRY_RUN else None
            if self._labels is None:
                try:
                    self._labels = self._probe_labels(t)
                except Exception:  # noqa: BLE001
                    log.exception("conntrack labels")
                    self._labels = False
            if listed:
                try:
                    self.traffic.update(self.clients)
                except Exception:  # noqa: BLE001
                    log.exception("traffic")
            try:
                self._account(t, st)
                self._account_rules(t, st)
                if not config.DRY_RUN:
                    self._sni_account()
                self._exit_quotas(st)
                self._rule_quotas(st)
                self._monthly_report(st)
            except Exception:  # noqa: BLE001
                log.exception("exit traffic")
            if listed:
                try:
                    limits.enforce(self)        # после таблиц учёта: трафик пользователей SOCKS5 — только из них (Ч3б.07)
                    limits.first_seen(self)
                except Exception:  # noqa: BLE001
                    log.exception("limits")
            if listed and st.get("dial"):
                try:
                    self.srv.sync_dials(st)     # сервер звонит клиенту сам: Endpoint по имени (сторона B обратного выхода, часть 6б)
                except Exception:  # noqa: BLE001
                    log.exception("dial")
            self.balancer.feed(self.by_client(st, self.traffic.take_recent()), clock())

            # пути исходящих адресов (1.25.0): сеть Docker, ip rule, таблицы — до выходов (туннель подключается с адреса)
            # и до правил nftables с метками адресов; не встал путь — «Напрямую — адрес» блокируется (Engine.resolve)
            try:
                self._addr_pass(t, st)
            except Exception:  # noqa: BLE001
                log.exception("addresses")
                self._addr_live = {}
            self._sync_upstreams(t, st)
            try:
                self._sync_rexit_fw(st)         # порт обратных выходов на хосте (этап 3.1, часть 6а)
            except Exception:  # noqa: BLE001
                log.exception("reverse exits")
            # ip rule запущенных выходов — сразу, до DNS на сервере и правил nftables с их метками
            self._sync_rules(t, add_only=True)
            self._update_health(t, st)
            self._spare_note(st)                # выходы с запасным адресом — присмотр между проходами (#70)
            try:
                self._balance(st)
            except Exception:  # noqa: BLE001
                log.exception("balance")
                self.bal, self.bal_new, self.bal_nums, self.bal_by = {}, None, set(), {}
            # политики клиентов дальше в проходе одни и те же (посредник, DNS, правила): считаются один раз (_policies)
            self._pol_memo = {"st": st, "tid": threading.get_ident(), "v": {}}
            try:
                self._sync_sox(t, st)           # порты выходов SOCKS5 — до правил, которые на них ведут
            except Exception:  # noqa: BLE001 — выходы SOCKS5 не работают (sox_alive), остальное идёт дальше
                log.exception("SOCKS5 exits")
            try:
                sniff = self._sync_sni(t, st)
            except Exception as e:  # noqa: BLE001
                log.exception("sniproxy")
                self.sni_state = {"state": "error", "error": msg_of(e)}
                sniff = None        # правила по доменам не действуют, по адресам — как обычно
            try:
                self._sync_dns(t, st)
            except Exception as e:  # noqa: BLE001
                log.exception("dnsproxy")
                self.dns_state = {"state": "error", "error": msg_of(e)}
            try:
                self._dns_gate(t, st)           # режим хоста: порт 53 держит программа панели — открыт клиентам, чужая — закрыт
            except Exception:  # noqa: BLE001
                log.exception("port 53")

            if self._quic_key != t.key:              # другое ядро (новая цель) — проверить заново
                self._quic_key, self._quic_nft = t.key, None
            quic = self.quic_wanted(sniff)
            strict = self.strict_blocked(st, sniff)
            if strict != self.strict_on:
                self.strict_on = strict
                self.event("warn" if strict else "info", Msg("ev.dom_strict_on" if strict else "ev.dom_strict_off"))
            text = self.build_ruleset(t, st, sniff, quic, sni_wait=getattr(self, "_sni_wait", False))
            h = _sha(text)
            ifs = tuple(system.client_ifaces(t))    # с какими интерфейсами клиентов этот набор (режим хоста: и awgw0)
            cur = t.ns(["nft", "list", "chain", "ip", config.NFT_TABLE, "c_prerouting"], check=False)
            # вместо набора панели стоят правила «до панели»: таблицу панели убрали, и служба сервера, запущенная до
            # следующего прохода, загрузила свой файл (выходы в блок) — тот же текст панели ядро тогда не получило бы
            # никогда (стенд части 1в этапа 2.3: выходы и DNS через выход не работали до любой смены правил)
            # И стоит ли в цепочке хоть что-то: `nft flush table` стирает строки, а цепочки оставляет — ответ «есть», правил нет, и все
            # клиенты, и «Блокировать», шли прямо с сервера, пока кто-нибудь не нажмёт кнопку (Я1а.14)
            chain = getattr(cur, "stdout", "") or ""
            present = cur.returncode == 0 and "goto p_global" in chain and nftgen.HOLD_MARK not in chain
            # таблица стояла на этой цели и пропала — правила на хосте сбросили целиком (служба nftables, чужой скрипт)
            flushed = not present and bool(self.applied_hash)
            if h != self.applied_hash or not present:
                path = os.path.join(RUN_DIR, "ruleset.nft")
                try:
                    self._put_rules(t, st, path, text)
                except (subprocess.TimeoutExpired, OSError):
                    if not present:
                        self._close_forward(t)  # nft завис или не запустился — тоже не «без правил» (П14)
                    raise
                except system.SysError as e:
                    if not present:
                        self._close_forward(t)  # новая сеть без таблицы панели: не «без правил» (П14)
                    big = wmem_msg(str(e))
                    if big:
                        raise system.SysError(big) from e
                    if self.limits_on() and self.rule_limits(st) and "limit" in str(e) and \
                            self._kernel_blames(t, st, sniff, quic, "_rlim_ok"):
                        # ядро без «limit» в nftables (урезанные сборки): правила — без ограничения скорости, остальное
                        # (учёт по правилам) как было; следующий проход ставит набор без него
                        self._rlim_ok = False
                        self.event("warn", Msg("ev.rlim_off", error=str(e)[-300:]))
                        raise
                    if self.labels_on() and "label" in str(e) and self._kernel_blames(t, st, sniff, quic, "_labels"):
                        # ядро приняло проверку меток, но не весь набор: учёт по правилам выключить; прежние правила
                        # остаются на месте, следующий проход ставит набор без меток (и посредник — с теми же политиками)
                        self._labels, self.racct_state = False, "off"
                        self.event("warn", Msg("ev.racct_off", error=str(e)[-300:]))
                        raise
                    if not quic or "queue" not in str(e):
                        raise
                    # ядро без nft_queue (OpenVZ/LXC, урезанные сборки): QUIC у этих клиентов — блок, как раньше
                    self._quic_nft = False
                    self.event("warn", Msg("ev.quic_no_queue"))
                    text = self.build_ruleset(t, st, sniff, False, sni_wait=getattr(self, "_sni_wait", False))
                    h = _sha(text)
                    self._put_rules(t, st, path, text)
                if quic and self._quic_nft is None:
                    self._quic_nft = True
                # набор с q_lab стоит: со следующей настройки посредника вердикт QUIC несёт номер правила
                self._qlab_key = t.key if quic and self.labels_on() else None
                # набор с rl_lab стоит: со следующей настройки посредника его сокеты несут номер ограничения скорости
                self._rlim_key = t.key if self.labels_on() else None
                if self.applied_hash and present:
                    self.event("info", Msg("ev.rules_applied"))
                self.applied_hash = h
                self._rules_note(t)
                self.last_apply = time.time()
                self._applied_ifaces = ifs
                self._applied_closed = tuple(system.closed_ifaces(t))   # режим хоста: закрытые (выключенные) — не «стоят»
                # таблица «фильтра по DNS» прежнего выпуска (до 1.27.0: в режиме хоста — на самом хосте) — прочь, раз на
                # цель и только после своего набора: её цепочка ставила пакетам клиентов бит, который правила 1.26.0 снимали
                self._drop_old_dom(t)
                dns_by = (t.key, self.dns_targets(t, st))
                if not present or dns_by != getattr(self, "_dns_by", None):
                    self._dns_moved(t)      # панель запущена, правила сбрасывали, «DNS на сервере» переключили (Ч1б.03)
                self._dns_by = dns_by
                # и первый проход после запуска панели: правила могли сбросить, пока её не было (Т6). Только у поднятого
                # сервера — иначе правило встало бы раньше, чем его поставит сам сервер, и задвоилось бы. «Поднят» — не
                # «интерфейс есть»: PostUp awg-quick идёт последним, после маршрута на каждого клиента — при загрузке
                # с сотнями клиентов панель успевала раньше, с ложным «правила сброшены» (У3)
                if t.kind == "host" and not system.awg_is_off(t) and \
                        (flushed or (fresh and t.is_up() and not getattr(t, "starting", bool)())):
                    self._host_nat_back(t)          # выключенному AmneziaWG — нет: его PostUp поставит включение
                    self._nat_watch_at = clock() + HOST_NAT_EVERY
                # сервер WireGuard на хосте (этап 2.2, часть 3): его PostUp — тоже (Л1.05). Его служба уже поднята — у
                # только что запущенной PostUp ещё идёт: проверка сама поставила бы правила дважды (У3)
                w = getattr(t, "wg", None)
                if t.kind == "host" and w is not None and (flushed or fresh) and not w.starting():
                    self._host_nat_back(w)
                if flushed:
                    self._socks_hooks_key = None    # и пересылку входа SOCKS5 на хосте (часть 3в2) — заново, по факту
                    self._input_ifs = None          # и разрешения INPUT (Я1б.13): тот же сброс стёр и их
            for r in self.rt.values():
                r.ruled = True
            self._pol_memo = None
            self._save_hold(t, st)
            try:
                self._router_ready(t)           # правила панели стоят — маршруты к клиентам и адрес готовности (1.27.0)
            except Exception:  # noqa: BLE001
                log.exception("router ready")
            else:
                # порт входа SOCKS5 (С25) — когда стоят и его страж, и правила маршрутизатора с его подсетью, и маршрут к
                # ней: панель открывает порт в сети хоста и передаёт программе. Раньше — попытки пользователей уходили бы
                # в маршрутизатор, который их подсеть ещё не пропускает (в отказ, но зря). Режим хоста (этап 2.4, часть
                # 3в2): сначала кабель входа, пересылка его подсети и страж — после правил с его интерфейсом
                try:
                    self._socks_host_up(t, st)
                except Exception:  # noqa: BLE001
                    log.exception("SOCKS5 input on the host")
                try:
                    self._sync_socks_port(t)
                except Exception:  # noqa: BLE001
                    log.exception("SOCKS5 port")
            try:
                self._wg_host_up(t)             # режим хоста: служба WireGuard — только после правил с её интерфейсом
            except Exception:  # noqa: BLE001
                log.exception("WireGuard server on the host")
            try:
                self._awg_host_up(t, st)        # и включённая снова служба AmneziaWG (этап 2.3, часть 1б)
            except Exception:  # noqa: BLE001
                log.exception("AmneziaWG server on the host")
            try:
                self._sync_in(t, st)            # свои порты входящих адресов (этап 4) — после стража и ворот: порт ведёт прямо во вход
            except Exception:  # noqa: BLE001
                log.exception("ports of incoming addresses")
            try:
                self._input_rules_follow(t)     # входящие к DNS и посреднику — и с интерфейса WireGuard (режим хоста)
            except Exception:  # noqa: BLE001
                log.exception("input rules")
            if t.kind == "host" and not config.DRY_RUN:
                self._host_nat_watch(t)         # пересылка и NAT PostUp — и после сброса одних правил iptables
            self._app_autostart(t, st)
            self._sync_rules(t)
            try:
                self._run_drops(t, st)          # ручная смена пути: обрыв соединений, у которых он сменился (1.25.0)
            except Exception:  # noqa: BLE001
                log.exception("connections with a new path")
            try:
                self._road_drops(t, st)         # выход упал или вернулся: соединения с подменой адреса от прежней дороги
            except Exception:  # noqa: BLE001
                log.exception("connections of exits with a new way")
            try:
                self._sox_drops(t, st)             # и всё, что шло через выход SOCKS5, который перестал работать
            except Exception:  # noqa: BLE001
                log.exception("connections of SOCKS5 exits")
            if listed:
                try:
                    self.srv.sync_devices()     # правила с адресами новых устройств стоят — включить их (#88, этап 3.2, часть 3а)
                except Exception:  # noqa: BLE001
                    log.exception("devices of clients")
                try:
                    self.srv.sync_live()        # сервер пускает того, кого в его файле нет: панель умерла посреди правки (Ю1.11)
                except Exception:  # noqa: BLE001
                    log.exception("clients of the running server")
            try:
                self._addr_pass(t, st, add_only=False)      # ip rule адресов, которых больше нет
            except Exception:  # noqa: BLE001
                log.exception("addresses")
            try:
                self._sync_v6(t)
            except Exception:  # noqa: BLE001
                log.exception("ipv6 table")
            try:
                self._sync_shaping(t, st)
            except Exception as e:  # noqa: BLE001
                log.exception("shaping")
                self.shape_state = {"state": "error", "error": msg_of(e)}
            self._done = (st, self._drop_upto)
            self._pass_done()

    def _docker_silent(self, e: BaseException) -> bool:
        """Режим контейнера: Docker не ответил, а маршрутизатор прежней цели жив (Ч6.11) — выходы, правила и серверы работают и без
        Docker: проход кончается, ничего не трогая. До 1.27.0 один ответ позже 10 с значил «сервера нет» — панель останавливала
        все выходы, и у клиентов с выходом не было интернета, пока Docker не ответит. Ответ «ошибка» (5xx: Docker перегружен) и команда,
        не ответившая за срок, — то же молчание (Я1б.03). Отказ по делу (4xx: адрес маршрутизатора в связи занят) — выходы тоже не
        трогать, но VPN, может быть, и не работает: причина — в шапку и событием «сервер недоступен». Сказать — один раз."""
        code = getattr(e, "docker", 0)
        if not (code or isinstance(e, (OSError, http.client.HTTPException, subprocess.TimeoutExpired))) or not self._router_lives():
            return False
        refused = 0 < code < 500
        self.target_error = msg_of(e) if refused else Msg("ev.docker_silent", error=msg_of(e)[:200])
        if not getattr(self, "_docker_quiet", False):
            self._docker_quiet = True
            if refused:
                self.event("error", Msg("ev.target_lost", error=self.target_error))
            else:
                self.event("warn", self.target_error)
        return True

    def _router_lives(self) -> bool:
        """Режим контейнера: маршрутизатор прежней цели жив — выходы и правила в его сети работают."""
        t = self.target
        return getattr(t, "kind", None) == "router" and not t.gone()

    def _helpers_back(self) -> None:
        """Проход кончился раньше программ выходов SOCKS5, DNS и правил по доменам, а Docker им не нужен (Ш3.05): упавшую или зависшую поднять с
        прежней целью и настройками последнего удачного прохода — правила в ядре от него же, а изменения ждут все вместе
        («изменения не применяются»), и сменам пути сказано быть не должно (_drop_upto). Без этого имён не было ни у кого, пока
        Docker не ответит. Работающую не трогать: файлы выключенного контейнера не панелью читаются через Docker, и «не
        прочиталось» остановило бы её."""
        t, (st, upto) = self.target, getattr(self, "_done", (None, None))
        if st is None or config.DRY_RUN:
            return
        self._drop_upto = upto
        for d, hung, sync in ((self.sox, self._sox_hung, self._sync_sox), (self.sni, self._sni_hung, self._sync_sni),
                              (self.dns, self._dns_hung, self._sync_dns)):
            if d is not None and d.proc.poll() is None and not hung():
                continue
            try:
                sync(t, st)
            except Exception:  # noqa: BLE001 — следующий проход попробует снова
                log.exception("a helper while Docker is silent")

    @staticmethod
    def _others_wanted(st: dict) -> bool:
        """Режим хоста без сервера AmneziaWG: есть ли кому работать — сервер WireGuard или вход SOCKS5 уже созданы или включены
        человеком (записью: «записи нет» — не повод делать сервер там, где не создан и первый)."""
        from .. import socksbox, wginput
        return any(protos.section(st, p).get(protos.switch_key(p)) is True for p in ("wg", "socks")) or \
            wginput.read_conf() is not None or socksbox.read_conf() is not None

    def _follow_host(self, t: system.Target) -> None:
        """Сервер на хосте, та же цель (ключ на хосте не меняется). Интерфейс сервера пересоздаётся при перезапуске службы — с
        настройкой по умолчанию (и сервера WireGuard на хосте, этап 2.2, часть 3). И цель — этого прохода: сервер WireGuard
        на хосте (t.wg, t.wg_net) у неё свой каждый проход, а всё вне прохода (клиенты, его конфиг, порт — API) смотрит
        engine.target — иначе шло бы к службе, какой она была при первом проходе панели (не запущена — «не работает»)."""
        if not config.DRY_RUN:
            for n in system.client_ifaces(t):
                t.ns(["sysctl", "-qw", f"net.ipv4.conf.{n}.rp_filter=2"], check=False)
        self.target = t

    def _kernel_blames(self, t: system.Target, st: dict, sniff, quic: bool, attr: str) -> bool:
        """Набор не встал, и в ошибке есть «label» или «limit»: виноваты ли метки соединений (attr "_labels") или
        ограничения скорости правил ("_rlim_ok")? nft печатает строку, на которой споткнулся, а метка соединения стоит в
        каждой строке политики — само слово ещё не значит, что ядро их не умеет. Тот же набор без них ядро принимает
        (nft -c) — виноваты они, их выключают; не принимает — ошибка в другом: выключать нечего, проход падает, как раньше
        (иначе учёт, лимиты и скорость правил молча выключались бы до перезапуска из-за чужой ошибки)."""
        old, slots = getattr(self, attr, None), dict(self._sniff_slots)
        try:
            setattr(self, attr, False)
            text = self.build_ruleset(t, st, sniff, quic, sni_wait=getattr(self, "_sni_wait", False))
        finally:
            setattr(self, attr, old)
            # номера политик посредника — как были: пробный набор не должен их сдвигать
            self._sniff_slots.clear()
            self._sniff_slots.update(slots)
        path = os.path.join(RUN_DIR, "ruleset-check.nft")
        with open(path, "w") as f:
            f.write(text)
        p = t.ns(["nft", "-c", "-f", path], check=False, timeout=60)
        if p.returncode != 0:
            log.warning("rule set refused, but not for %s: %s", attr.strip("_"), (p.stderr or "").strip()[-300:])
        return p.returncode == 0

    def _pass_done(self) -> None:
        """Проход удался. Сервер после смены движка или перезапуска из панели снова работает (интерфейс на месте) —
        шапка больше не ждёт (_settle)."""
        self.last_error = None
        self.last_reconcile = time.time()
        if getattr(self, "_srv_up", True):
            self._settle = None

    def teardown(self, stay: dict | None = None) -> None:
        """Полностью убирает следы панели (как будто её не было). stay — состояние панели, когда это остановка с «Когда
        панель останавливают → Вернуть всё напрямую» (shutdown), а не удаление или уход из режима хоста: без панели всё
        работает дальше — маршрутизатор сохраняет свой файл «до панели» (подмена адреса клиентов: после его перезапуска или
        перезагрузки без панели клиенты идут напрямую, а не ждут её — до части 2д этапа 2.4 файл стирался, и маршрутизатор
        без него не брал адрес готовности). Трафик — напрямую, а «DNS на сервере» отвечать некому: имён у клиентов нет, пока
        панель не вернётся, и их запросы никуда не уходят (владелец 2026-12-23: «ничего мимо правил никогда не уходит»; до
        этапа 3.2, части 7 ядро отдавало их первому серверу DNS без шифрования)."""
        with self.lock:
            t = self.target
            self._stop_all()
            self._stop_sni()
            self._stop_dns()
            # остановили сами, не падение: запустятся снова — сразу, без паузы «после падения» (60 с; как при новой цели)
            self._sni_retry, self._dns_retry = 0.0, 0.0
            if t:
                self._clear_shaping(t)
                self._drop_hold(t)
                self._rules_unnote(t)
                if not config.DRY_RUN:
                    try:
                        system.app_autostart_back()     # контейнер приложения AmneziaVPN снова запускается сам (Л10.01)
                    except Exception:  # noqa: BLE001
                        log.exception("restart policy back")
                    system.gate_open(always=True)       # ворота порта контейнера приложения (О1) — не оставлять
                    if stay is None:
                        inaddr.drop()                   # свои порты входящих адресов; «Вернуть всё напрямую» — серверы работают, и порты с ними
                router = t.kind == "router" and not config.DRY_RUN
                put = False
                if router:
                    # маршрутизатор без правил панели: «Вернуть всё напрямую» — подмена адреса клиентов на выходе в интернет
                    # одной транзакцией
                    # вместо таблицы панели (restore_ruleset начинается с delete table) и раньше остальных таблиц: до этапа 2.4,
                    # части 2д2 таблицу панели сначала удаляли, и в этот миг маршрутизатор пропускал клиентов без подмены
                    # адреса — соединение, начатое в нём, получало запись conntrack «без подмены» и после правил шло с адресом
                    # клиента (таблица хоста awgr_out его отбрасывала): поток UDP висел, пока шлёт, TCP — до 2 минут
                    p6 = os.path.join(RUN_DIR, "ruleset-restore.nft")
                    with open(p6, "w") as f:
                        f.write(routernet.restore_ruleset(t.iface))
                    put = getattr(t.ns(["nft", "-f", p6], check=False, timeout=30), "returncode", 1) == 0
                if not put:
                    t.ns(["nft", "delete", "table", "ip", config.NFT_TABLE], check=False)
                t.ns(["nft", "delete", "table", "ip", nftgen.OLD_DOM_TABLE], check=False)   # «фильтр по DNS» до 1.27.0
                t.ns(["nft", "delete", "table", "ip", nftgen.ACCT_TABLE], check=False)
                t.ns(["nft", "delete", "table", "ip", nftgen.RACCT_TABLE], check=False)   # учёт по правилам (1.24.0)
                t.ns(["nft", "delete", "table", "ip6", "awgr6"], check=False)      # server.V6_TABLE
                if router:
                    if stay is not None:
                        try:
                            self._save_router_hold(t, stay, True)
                        except Exception as e:  # noqa: BLE001 — без файла маршрутизатор после перезапуска ждёт панель
                            log.warning("router rules «before the panel» on a stop: %s", e)
                if stay is not None and not config.DRY_RUN:
                    self._dns_moved(t, timeout=3)       # срок — из 10 с, которые Docker даёт на остановку
                self._dns_by = None
                self._v6_key = None
                self._input_rule(t, "del")
                self._input_rule(t, "del", [("udp", DNS_PORT), ("tcp", DNS_PORT)])
                self._sox_input(t, "del")
                if getattr(self, "_rexit_fw", ()) != ():
                    # порт обратного выхода на хосте: туннеля уже нет, а открытым он оставался, пока панель стоит (Щ3.07)
                    from .. import revexit
                    revexit.fw_drop(timeout=3)          # срок — из 10 с, которые Docker даёт на остановку
                    self._rexit_fw = ()
                self._acct_key = None
                self._racct_slots = None
                p = t.ns(["ip", "-j", "rule", "show"], check=False)
                try:
                    for rule in json.loads(p.stdout or "[]"):
                        prio = rule.get("priority", 0)
                        if (near := routernet.near_rule(rule)):
                            t.ns(["ip", "rule", "del", *near.split()], check=False)
                        if config.RULE_PRIO_BASE < prio <= config.RULE_PRIO_BASE + config.MAX_UPSTREAMS:
                            t.ns(["ip", "rule", "del", "priority", str(prio)], check=False)
                            t.ns(["ip", "route", "flush", "table",
                                  str(config.TABLE_BASE + prio - config.RULE_PRIO_BASE)], check=False)
                        # пути исходящих адресов (1.25.0); сами адреса и сети Docker убирает только удаление панели
                        if config.ADDR_PRIO_BASE < prio <= config.ADDR_PRIO_BASE + config.ADDR_MAX:
                            t.ns(["ip", "rule", "del", "priority", str(prio)], check=False)
                            t.ns(["ip", "route", "flush", "table",
                                  str(config.ADDR_TABLE_BASE + prio - config.ADDR_PRIO_BASE)], check=False)
                except ValueError:
                    pass
                routernet.flush_exits(t, self._nets_of_clients(t), range(config.MARK_BASE + 1, config.MARK_BASE + config.MAX_UPSTREAMS + 1),
                                      [ip for _, ip in self._tunnel_ips(stay)], timeout=3)
                self._addr_live, self._addr_routes = {}, None
            self.applied_hash = None

    def shutdown(self) -> None:
        self.stop_ev.set()
        self.wake.set()
        self.traffic.save()
        rev = self.store.rev
        st = self.store.snapshot()
        restore = st["settings"].get("on_stop") == "restore"
        if self._hold_key and (self._hold_key[1], self._hold_key[-1]) != (restore, rev) and self.target and self.target.exists:
            # настройки только что сменили, и прохода с ними ещё не было: файл правил «до панели» — по ним, иначе после перезагрузки сервера
            # клиенты до запуска панели шли бы напрямую (Ю2.03, Я1б.01) или, наоборот, сидели без интернета
            with self.lock:
                self._st_rev = rev
                self._save_hold(self.target, st)
        if restore:
            self.teardown(stay=st)
        else:
            with self.lock:
                self._stop_all()
                had = self.sni is not None
                t = self.target
                if t and t.exists and not config.DRY_RUN:
                    # без sniproxy.py: у клиентов с правилами по доменам TCP 80/443 и QUIC — в блок, пока панели нет,
                    # а не по правилам по адресам (с «Напрямую» сайты из правила шли бы с адреса сервера, З2); с
                    # галочкой routing.strict — весь их трафик. И когда посредник упал до остановки: применённые
                    # правила тогда без него, и правила по доменам не действовали бы всё время, пока панели нет.
                    # Первыми, до остановки посредника и DNS (каждая — до 5 с): Docker ждёт панель 10 с
                    try:
                        self._dns_gate(t, st, shut=True)    # порт 53 освободится — своей программе DNS владельца имена не достаются
                    except Exception:  # noqa: BLE001
                        log.exception("port 53")
                    try:
                        if (had or self.domain_rules_on(st)) and getattr(self, "_listed", True):       # клиентов так и не прочли — не трогать (Я6а.12)
                            p = os.path.join(RUN_DIR, "ruleset.nft")
                            with open(p, "w") as f:
                                f.write(self.build_ruleset(t, st, None, sni_wait=True))
                            t.ns(["nft", "-f", p], check=False, timeout=60)
                    except Exception:  # noqa: BLE001
                        log.exception("ruleset without sniproxy")
                if had:
                    self._stop_sni()
                # DNS клиентов перенаправлен на DNS на сервере (П5): пока панели нет, имена не разрешаются, но и мимо
                # выходов не уходят; с «Вернуть всё напрямую» (teardown выше) перенаправления нет
                self._stop_dns()
