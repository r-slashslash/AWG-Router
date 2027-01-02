"""Туннели к выходам (AmneziaWG и WireGuard — awgrN; выходы SOCKS5 — общая программа, engine/sox.py): запуск и остановка,
движок выходов (AmneziaWG — модуль ядра или amneziawg-go, WireGuard — WireGuard ядра), их живость по рукопожатиям, повторный
разбор имён, счётчики трафика и квоты."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import time

from .. import awgconf, config, cps, groups, limits, netns, nftgen, probe, protos, revexit, socks, system, traffic
from ..i18n import Msg, msg_of
from ..store import Store
from ..traffic import month_key
from .common import KERNEL_MIN, LOG_DIR, RUN_DIR, UpRT, _sha, clock, link_kind, log

SOCK_DIR = "/var/run/amneziawg"
BURST_ODD = 2                # проверок прокси подряд, где пачка — без ответа, а по шагам он работает: дальше — по шагам (Щ2.14)
RERESOLVE_AFTER = 30     # туннель с именем в Endpoint не отвечает столько секунд после запуска — разбираем заново
RERESOLVE_EVERY = 60     # и потом не чаще, чем раз в столько секунд
BUSY_PAUSE, BUSY_SECS = 5, 150           # порт обратного выхода занят: столько с повторять каждым проходом — скорее всего, его держит
                                         # прежний туннель в сети умершего маршрутизатора (~105 с, Щ3.06), — дальше как всех
UP_PAUSES = (10, 30, 60, 120, 300)      # пауза перед новой попыткой запустить выход, с
# параметры AWG 3.1: модуль ядра старше KERNEL_MIN их не принимает, и сервер не поднимается
AWG31_KEYS = re.compile(r"^\s*(HeaderProtectionKey|ContentPaddingAddition|RandomTrailers|DisableCookies)\s*=",
                        re.M | re.I)
SERVER_ENGINE_EVERY = 60     # с: как часто заново смотреть, чем работает интерфейс сервера
FLAP_SECS = 60                          # туннель упал раньше — считаем неудачным запуском
CONNECTING_SECS = 30     # с после запуска выхода без ответа: «подключается» — его клиенты в блоке, а не на резерве
# Выход AWG с живым рукопожатием проверяется и за туннелем (probe.beyond) раз в BEYOND_EVERY; BEYOND_FAILS неудач
# подряд — выход лежит (резерв, событие): программа на выходе отвечает, а интернета за ним нет (Л3.11). Считается это
# только у выхода, за которым интернет хоть раз отвечал (BEYOND_SEEN: выход → его конфиг; новый конфиг — заново): выход
# в сеть офиса или дома, где интернета нет по замыслу, иначе через 3 минуты уходил бы на резерв (решение владельца)
BEYOND_EVERY = 60
BEYOND_FAILS = 3
BEYOND_DOWN = 15         # с: …лежащий — чаще, как CHECK_DOWN у SOCKS5: интернет за ним починили — клиенты на нём сразу (Я4а.10)
BEYOND_SEEN = os.path.join(config.DATA_DIR, "beyond-seen.json")
UP_SEEN = os.path.join(config.DATA_DIR, "exits-up.json")         # выход → конфиг, с которым он работал: лёг ли он за перезапуск панели (_left_up)
DOWN_TOLD = os.path.join(config.DATA_DIR, "exits-down.json")     # выходы, о которых сказано «лёг»: только им говорится «снова работает»
REV_SEEN = os.path.join(config.DATA_DIR, "rexit-seen.json")      # обратные выходы: откуда их сервер звонил в последний раз
# Выход SOCKS5: проходит ли UDP (UDP ASSOCIATE прокси) — сразу после запуска и раз в UDP_EVERY. Без UDP у клиентов без
# «DNS на сервере» не находились имена сайтов, а панель писала «работает» (Л3.14); выход при этом рабочий — TCP идёт
UDP_EVERY = 300
HANDSHAKE_POLL = 0.5     # с: как часто смотреть, ответил ли только что запущенный выход AWG
CLIENT_SPEED_EVERY = 2.5  # с: скорость клиентов в списке — не чаще одного замера счётчиков сервера за столько секунд
CLIENT_SPEED_GAP = 30    # с: прошлый замер старше (панель никто не смотрел) — скорость считается заново
CLIENT_SPEED_WAIT = 1.0  # с: столько ответ опроса ждёт замер; дольше (сервер завис) — прежняя скорость, замер идёт дальше
CLIENT_SPEED_PAUSE = 10  # с: замер не удался (сервер перезапускается, `awg show` не отвечает) — следующий не раньше
_speed_lock = threading.Lock()
_seen_lock = threading.Lock()       # проверки выходов кончаются по нескольку сразу, каждая в своём потоке, а пишут в один файл (Я4а.05)


AWG_EACH_SECS = 2.0      # с: общий `awg show all dump` завис — каждый туннель AWG спрашивается отдельно, все сразу, столько
AWG_ALL_RETRY = 60       # с: после зависшего общего ответа (или туннеля) проходы спрашивают туннели по одному столько секунд
WG_PROBE_IF = "awgr-wgexit"     # пробный интерфейс WireGuard (wg_kernel); не имя службы и входа («awgr-wgprobe»): проба в тот же
#                                 миг сказала бы им «ядро без WireGuard»


def tool_of(r) -> str:
    """Чем настраивать и спрашивать туннель выхода: WireGuard ядра — `wg`, модуль AmneziaWG и amneziawg-go — `awg` (`awg`
    интерфейсов WireGuard не видит, `wg` — интерфейсов AmneziaWG)."""
    return "wg" if getattr(r, "engine", None) == "wg" else "awg"


def _worked(h: dict | None) -> bool:
    """Выход работал до этой проверки: работает сейчас или работал до того, как туннель запустили заново (он ещё подключается)."""
    return bool(h and (h.get("healthy") or h.get("worked")))


def _seen_from(path: str) -> dict[str, str]:
    """Что панель помнила о выходах: uid → строка; файла нет или он испорчен — ничего."""
    try:
        with open(path) as f:
            return {str(k): str(v) for k, v in json.load(f).items()}
    except (OSError, ValueError, AttributeError):
        return {}


class TunnelsMixin:
    """Туннели выходов: запуск, остановка, живость, трафик и квоты (часть Engine)."""
    # ------------------------------------------------------------ скорость клиентов
    def client_speeds(self) -> dict[str, list[int]]:
        """Скорость клиентов сейчас для списка клиентов (1.23.0): {ключ: [к клиенту, от клиента]}, байт/с — по
        счётчикам сервера (`awg show dump`) между двумя замерами. Замер — по запросу браузера, не чаще
        CLIENT_SPEED_EVERY: панель никто не смотрит — сервер не опрашивается. Без движения — клиента нет в ответе.
        Замер идёт в своём потоке, и опрос ждёт его не дольше CLIENT_SPEED_WAIT: `awg show` завис (сбой
        amneziawg-go, модуля) — панель не кажется отключённой, а остальные опросы берут прежний ответ сразу
        (проверка 1.23.0). У каждого сервера VPN замер свой (Я0.01): один завис или выключен — скорость клиентов
        другого есть. У пользователей SOCKS5 её нет: их счётчики панель читает раз в проход."""
        now, t, ths = time.time(), self.target, []
        with _speed_lock:
            every = self.__dict__.setdefault("_cspeed", {})
            for p in protos.CONFIGS:
                s = every.setdefault(p, {"at": 0.0, "prev": None, "rates": {}, "busy": False})
                if s["busy"] or now - s["at"] < CLIENT_SPEED_EVERY:
                    continue
                srv = system.server_of(t, p) if t is not None and t.exists else None
                if srv is None:
                    s["rates"] = {}
                    continue
                s["at"], s["busy"] = now, True
                ths.append(threading.Thread(target=self._speed_sample, args=(s, srv, now), name="client-speed", daemon=True))
        for th in ths:
            th.start()
        till = time.monotonic() + CLIENT_SPEED_WAIT
        for th in ths:
            th.join(max(0.0, till - time.monotonic()))
        return {pk: v for s in every.values() for pk, v in s["rates"].items()}

    def _speed_sample(self, s: dict, t, now: float) -> None:
        """Один замер одного сервера t (в режиме контейнера — вход, 1.27.0)."""
        try:
            live = t.dump()
        except Exception:  # noqa: BLE001  — сервер выключен, перезапускается или не отвечает
            live = None
        with _speed_lock:
            s["busy"] = False
            if live is None:
                s["at"] = time.time() + CLIENT_SPEED_PAUSE - CLIENT_SPEED_EVERY
                s["rates"] = {}                 # прежняя скорость стояла бы у клиента вечно: сервер выключили (Я0.02)
                return
            cur = {pk: (p["rx"], p["tx"]) for pk, p in live.items()}
            prev, s["prev"] = s["prev"], (now, t.key, cur)
            rates: dict[str, list[int]] = {}
            if prev and prev[1] == t.key and 0 < now - prev[0] <= CLIENT_SPEED_GAP:
                dt = now - prev[0]
                for pk, (rx, tx) in cur.items():
                    o = prev[2].get(pk)
                    if o and rx >= o[0] and tx >= o[1] and (rx > o[0] or tx > o[1]):
                        rates[pk] = [round((tx - o[1]) / dt), round((rx - o[0]) / dt)]
            s["rates"] = rates

    def parsed(self, u: dict) -> awgconf.UpstreamConf:
        h = _sha(u["config"])
        if h not in self._parsed:
            if len(self._parsed) >= self.PARSED_MAX:
                self._parsed = {}       # каждая правка конфига выхода добавляла запись навсегда
            self._parsed[h] = awgconf.parse_upstream(u["config"])
        return self._parsed[h]

    def _stop_up(self, uid: str) -> None:
        r = self.rt.pop(uid, None)
        if not r:
            return
        if getattr(r, "road", None):
            r.road.close()
        if r.proc and r.proc.poll() is None:
            r.proc.terminate()
            try:
                r.proc.wait(5)
            except subprocess.TimeoutExpired:
                r.proc.kill()
        if r.kind == "socks5":
            return                  # его соединения закроет программа, когда прочитает настройки без него (_sync_sox)
        t = self.target
        if t and t.key == r.target_key:
            t.ns(["ip", "link", "del", r.iface], check=False)
            if getattr(r, "rev", False) and t.kind == "router":     # обратный, не доехавший до маршрутизатора (_born_ns)
                system.HostTarget(config.AWG_IFACE or "awg0").ns(["ip", "link", "del", r.iface], check=False)
        try:
            os.remove(f"{SOCK_DIR}/{r.iface}.sock")
        except OSError:
            pass

    def _stop_all(self) -> None:
        for uid in list(self.rt):
            self._stop_up(uid)
        self._stop_sox()
        self._sox_retry = 0.0           # остановили сами: запустится снова — сразу, без паузы после падения (Я4б.06)

    def _stop_awg(self) -> None:
        """Туннели на движке AmneziaWG — прочь: его модуль выгружают или меняют на amneziawg-go, а они его держат. Выходы
        WireGuard на WireGuard ядра и выходы SOCKS5 к нему отношения не имеют — работают дальше (Р25)."""
        for uid, r in list(self.rt.items()):
            if r.kind != "socks5" and tool_of(r) == "awg":
                self._stop_up(uid)

    def _start_up(self, t: system.Target, uid: str, u: dict, pc: awgconf.UpstreamConf,
                  conf_hash: str, mark: int = 0, engine: str | None = None) -> None:
        r = UpRT(u["num"], conf_hash, t.key, pc.kind)
        r.mark = mark               # «Подключаться с адреса» (1.25.0): метка внешних пакетов туннеля, 0 — адрес системы
        r.plain = pc.plain
        ifn = r.iface
        t.ns(["ip", "link", "del", ifn], check=False)
        # опечатка, сохранённая раньше или пришедшая в копии: на порту 99999 `wg setconf` стоял бы 30 с, а с ним — все правки панели
        # (Я4а.14); Jmin больше Jmax у модуля ядра роняет весь сервер
        if pc.kind == "awg" and (bad := awgconf.start_problem(pc)):
            raise system.SysError(bad)
        # обратный выход (PR #71; этап 3.1, часть 6а): туннель ждёт звонка своего сервера на порту из конфига. Его сокет — в сети
        # хоста в обоих режимах: в режиме контейнера туннель создаётся там и только потом переезжает в маршрутизатор — сокет
        # WireGuard (и модуля AmneziaWG, и amneziawg-go) остаётся в сети, где он создан. Порт виден снаружи без Docker
        away = self._born_away(t, pc)
        born = system.HostTarget(config.AWG_IFACE or "awg0").ns if away else t.ns
        if pc.listen_port:
            r.rev = True
            r.port = port = pc.listen_port
            if away:
                born(["ip", "link", "del", ifn], check=False)       # кусок оборванного переезда
            if port in system.AWG_RESERVED:
                raise system.SysError(Msg("srv.port_dns", port=port))
            if not config.DRY_RUN and born(["ss", "-Huan", f"sport = :{port}"]).stdout.strip():
                raise system.SysError(Msg("sys.exit_port_busy", port=port))
        if pc.kind == "socks5":
            self._start_socks(t, r, pc)
            self.rt[uid] = r
            self._socks_res.pop(uid, None)
            self.event("info", Msg("ev.exit_up", name=u["name"], endpoint=pc.endpoint))        # туннеля у него нет (Щ4.05)
            return
        setconf = pc.setconf
        if not config.DRY_RUN and pc.endpoint:
            # имя из Endpoint разбираем здесь, в сети панели, до создания интерфейса: в сети
            # контейнера Amnezia свой резолвер не работает (127.0.0.53 от systemd-resolved)
            host = awgconf.split_endpoint(pc.endpoint)[0]
            if host in getattr(self, "_pre_failed", ()):       # уже ждали его в _prefetch_hosts
                raise system.SysError(Msg("cfg.endpoint_resolve", host=host))
            ip = getattr(self, "_pre", {}).get(host)
            if ip is None:
                try:
                    ip = awgconf.resolve_host(host)
                except awgconf.ConfigError as e:
                    raise system.SysError(e.msg) from None
            self._v6_route(t, ip)
            setconf = awgconf.setconf_for(pc, ip)
            self._start_road(r, pc, host, ip)
        if r.rev:
            # перезапуск: B со старым сеансом заново сам позвонит не раньше чем через 2 минуты — стучимся к нему сами (revexit.dial_back)
            setconf = revexit.dial_back(setconf, self._rev_seen().get(uid))
        setconf = awgconf.with_fwmark(setconf, r.mark)
        r.engine = engine or self.up_engine(t, pc)
        kernel_err = None       # awg setconf на модуле не прошёл: ошибка модуля или самого конфига
        if r.engine == "wg":
            # что ядро умеет WireGuard, уже известно (wg_kernel), а конфиг — из одних его ключей (plain): не принял — ошибка
            # этого выхода, с паузой и повтором, а не повод уводить его на движок AmneziaWG
            self.rt[uid] = r
            if not config.DRY_RUN:
                try:
                    born(["ip", "link", "add", ifn, "type", "wireguard"])
                except Exception:
                    self._wg_kernel = ("", False)       # модуль с тех пор убрали — следующая попытка спросит ядро заново
                    raise
                self._move_in(t, born, ifn, away)
            self._setconf(t, ifn, setconf, "wg")
        elif r.engine == "kernel":
            # Модуль не создал интерфейс — это отказ модуля: amneziawg-go до перезапуска сервера
            # (kernel_fallback). Не принял конфиг — ещё не ясно чей отказ: опечатка в конфиге
            # выхода не должна снимать с модуля все выходы, поэтому тот же конфиг сперва пробуем на amneziawg-go.
            try:
                if not config.DRY_RUN:
                    born(["ip", "link", "add", ifn, "type", "amneziawg"])
                    self._move_in(t, born, ifn, away)
            except Exception as e:  # noqa: BLE001
                t.ns(["ip", "link", "del", ifn], check=False)
                if away:
                    born(["ip", "link", "del", ifn], check=False)
                if not config.DRY_RUN and self._net_lost(t):
                    # сеть сервера пропала посреди прохода (контейнер перезапустили): это не отказ модуля, и выходы
                    # не переводятся на amneziawg-go — следующий проход запустит их в новой сети (П17)
                    raise system.SysError(msg_of(e)) from None
                self._kernel_failed(ifn, msg_of(e))
                r.engine = "go"
            else:
                try:
                    self._setconf(t, ifn, setconf)
                except Exception as e:  # noqa: BLE001
                    t.ns(["ip", "link", "del", ifn], check=False)
                    kernel_err, r.engine = msg_of(e), "go"
        if r.engine == "go":
            if not config.DRY_RUN:
                sock = f"{SOCK_DIR}/{ifn}.sock"
                try:
                    os.remove(sock)
                except OSError:
                    pass
                os.makedirs(SOCK_DIR, exist_ok=True)
                env = dict(os.environ, LOG_LEVEL="error")
                # у процесса своя копия дескриптора журнала — наш закрываем сразу,
                # иначе каждый перезапуск туннеля оставлял бы открытый файл
                with open(os.path.join(LOG_DIR, f"{ifn}.log"), "w") as logf:
                    r.proc = subprocess.Popen(
                        ["nsenter", "-t", str(1 if away else t.pid), "-n", "--", "amneziawg-go", "-f", ifn],
                        stdout=logf, stderr=subprocess.STDOUT, env=env, start_new_session=True)
                for _ in range(50):
                    if os.path.exists(sock) or r.proc.poll() is not None:
                        break
                    time.sleep(0.1)
                if not os.path.exists(sock):
                    r.proc.kill()
                    try:
                        r.proc.wait(5)          # не оставлять процесс-зомби
                    except subprocess.TimeoutExpired:
                        pass
                    raise system.SysError(Msg("sys.awg_start_failed", iface=ifn))
                if away:
                    # MTU — ещё в сети хоста: amneziawg-go узнаёт его по событиям своей сети, переехавший интерфейс их не шлёт
                    born(["ip", "link", "set", ifn, "mtu", str(pc.mtu)])
                    self._move_in(t, born, ifn, away)
            self.rt[uid] = r
            self._setconf(t, ifn, setconf)       # не прошёл и здесь — конфиг плох, модуль ни при чём
            if kernel_err is not None:                  # amneziawg-go принял то, что не принял модуль
                self._kernel_failed(ifn, kernel_err, conf=True, cause=cps.kernel_problem(pc.params))
        elif r.engine == "kernel":
            self.rt[uid] = r
        # Служебный link-local адрес: без IPv4-адреса ядро при включённом rp_filter
        # отбрасывает входящие пакеты на интерфейсе. Настоящий адрес туннеля (часто
        # из той же подсети 10.8.1.0/24, что и наши клиенты) подставляется через SNAT.
        t.ns(["ip", "addr", "replace", f"169.254.200.{u['num']}/32", "dev", ifn])
        t.ns(["ip", "link", "set", ifn, "mtu", str(pc.mtu), "up"])
        t.ns(["sysctl", "-qw", f"net.ipv4.conf.{ifn}.rp_filter=2"], check=False)
        self.event("info", Msg("ev.tunnel_up", iface=ifn, name=u["name"],
                               endpoint=pc.endpoint or f":{pc.listen_port}"))

    @staticmethod
    def _born_away(t: system.Target, pc: awgconf.UpstreamConf) -> bool:
        """Создаётся ли туннель выхода не в сети цели, а в сети хоста: обратный выход в режиме контейнера (его сокет ждёт там)."""
        return bool(pc.kind == "awg" and pc.listen_port and t.kind == "router")

    @staticmethod
    def _move_in(t: system.Target, born, ifn: str, away: bool) -> None:
        """Туннель, созданный в сети хоста (_born_away), — в сеть маршрутизатора; сокет остаётся, где родился. Не переехал — прочь."""
        if not away:
            return
        try:
            born(["ip", "link", "set", ifn, "netns", str(t.pid)])
        except Exception:
            born(["ip", "link", "del", ifn], check=False)
            raise

    @staticmethod
    def _net_lost(t: system.Target) -> bool:
        """Сети цели больше нет (контейнер перезапустили посреди прохода). Сеть хоста не пропадает, а awg0 на нём может не быть и
        законно (AmneziaWG выключен): по нему отказ модуля принимался за пропавшую сеть, и выход не запускался вовсе."""
        return bool(t.gone()) if t.kind == "host" else not t.is_up()

    def up_engine(self, t: system.Target, pc: awgconf.UpstreamConf, eng: str | None = None) -> str:
        """Чем запускать этот выход: обычный WireGuard — на WireGuard ядра Linux, от сервера AmneziaWG и его модуля он не
        зависит (1.27.0, этап 3.1, часть 4; Р25, С6, вместо решения 2026-11-14 «выходы идут за сервером» для них). Где ядро
        WireGuard не умеет (OpenVZ, LXC без модуля на хосте) — как выход AmneziaWG (eng): без маскировки они совместимы."""
        return "wg" if pc.plain and self.wg_kernel(t) else eng or self.exit_engine()

    def wg_kernel(self, t: system.Target) -> bool:
        """Умеет ли ядро WireGuard — пробным интерфейсом, один раз на цель; модуль ядро грузит по этому же запросу само.
        Ответ держится до новой цели или перезапуска панели: появись WireGuard посреди работы, выходы не перезапускаются.
        Спрашивать надо раньше запуска: выход, которому остаётся движок AmneziaWG, ждёт сервер (engine_pending).
        Сеть цели пропала посреди вопроса — это не ответ: SysError, следующий проход спросит новую (П17)."""
        if config.EXIT_ENGINE == "go":
            return False
        if config.DRY_RUN:
            return True
        known = self.__dict__.get("_wg_kernel", ("", False))
        if known[0] == t.key:
            return known[1]
        t.ns(["ip", "link", "del", WG_PROBE_IF], check=False)      # от панели, убитой посреди пробы: «уже есть» — не «не умеет»
        try:
            t.ns(["ip", "link", "add", WG_PROBE_IF, "type", "wireguard"], timeout=20)
            ok = True
        except Exception as e:  # noqa: BLE001
            if self._net_lost(t):
                raise system.SysError(msg_of(e)) from None
            log.info("no WireGuard in the kernel (%s): WireGuard exits run on the AmneziaWG engine", e)
            ok = False
        finally:
            t.ns(["ip", "link", "del", WG_PROBE_IF], check=False)
        self._wg_kernel = (t.key, ok)
        return ok

    def _tunnel_ips(self, st: dict | None = None) -> list[tuple[int, str]]:
        """[(номер выхода, адрес его туннеля)] выходов AmneziaWG и WireGuard из настроек: этим адресом подменён адрес клиентов и программ
        панели, идущих через выход."""
        out = []
        for u in (st or self.store.snapshot()).get("upstreams") or []:
            try:
                pc = self.parsed(u)
            except awgconf.ConfigError:         # испорченный конфиг: через такой выход никто и не шёл
                continue
            if pc.kind == "awg" and pc.address:
                out.append((u["num"], pc.address))
        return out

    def wg_exits_engine(self) -> str | None:
        """На чём сейчас работают выходы WireGuard — для «Движка AmneziaWG» на «Сервере»; нет ни одного — None."""
        return next((r.engine for r in list(self.rt.values()) if getattr(r, "plain", False)), None)

    def exit_engine(self, st: dict | None = None) -> str:
        """Чем запускать туннели к выходам AmneziaWG: тем же, чем работает сервер (выбора нет, решение владельца
        2026-11-14). Сервер на модуле ядра (его выбрал awg-quick: модуль загружен) — выходы тоже, если модуль
        3.x и не отказал (kernel_fallback держится до перезапуска сервера). EXIT_ENGINE=go|kernel в .env —
        для разбора проблем: всегда amneziawg-go или модуль без оглядки на сервер."""
        forced = config.EXIT_ENGINE
        if forced == "go" or self.kernel_fallback or not self.module_info()["ok"]:
            return "go"
        if forced == "kernel":
            return "kernel"
        return "kernel" if self.server_engine == "kernel" else "go"

    @staticmethod
    def _srv_born(srv: system.Target) -> str:
        """Тот же ли это запуск сервера. У контейнера новый запуск — новый key, а на хосте он прежний: после «Перезапустить» и сохранения
        настроек панель до минуты писала «перейдёт на модуль после перезапуска», и люди рвали связь ещё раз (Я8б.11)."""
        n = system.HostTarget.starts.get(srv.iface, 0) if srv.kind == "host" else 0
        return f"{srv.key}#{n}" if n else srv.key

    def _watch_engine(self, t: system.Target) -> None:
        """Чем работает интерфейс сервера (тип ссылки: amneziawg/wireguard — ядро, tun — amneziawg-go) и не
        загружен ли модуль старше KERNEL_MIN при конфиге 3.1: awg-quick сам берёт модуль, если он есть, и
        тогда сервер не поднимается — этого не видно ни в приложении AmneziaVPN, ни в панели."""
        now = time.time()
        if config.DRY_RUN:
            self.server_engine = "kernel" if self.module_info()["loaded"] else "go"
            return
        # интерфейс и ключ — сервера: в режиме контейнера (1.27.0) это вход, а у маршрутизатора `t.iface` — его связь
        # (macvlan или veth: ни модуль, ни amneziawg-go — «неизвестно», и выходы шли бы на amneziawg-go при сервере на
        # модуле); вход перезапустился, а маршрутизатор тот же — новый сервер, читать заново
        srv = system.server_of(t)
        if isinstance(srv, system.AwgOff):
            # выключен (этап 2.3, часть 1б): интерфейса нет — выходы идут тем, чем пошёл бы сервер (awg-quick берёт модуль,
            # если он загружен), а не на amneziawg-go из-за «неизвестно»: выключатель не должен перезапускать выходы
            self.server_engine = "kernel" if self.module_info()["loaded"] else "go"
            self._srv_iface = True
            self._srv_engine_at = (srv.key, now)
        elif self._srv_engine_at[0] != (key := self._srv_born(srv)) or now - self._srv_engine_at[1] >= SERVER_ENGINE_EVERY \
                or self.server_engine is None:
            p = srv.ns(["ip", "-d", "link", "show", srv.iface], check=False, timeout=10)
            out = p.stdout if p.returncode == 0 else ""
            self._srv_iface = p.returncode == 0
            seen = link_kind(out)
            if seen is not None or self._srv_engine_at[0] != key:
                self.server_engine = seen     # не прочиталось у той же цели — прежнее, выходы не дёргаем
            if self._srv_engine_at[0] != key and self._srv_engine_at[0]:
                self.kernel_fallback = None   # сервер перезапущен (новая цель): модуль пробуем снова
            self._srv_engine_at = (key, now)
        m = self.module_info()
        old = bool(m["loaded"] and m["version"]) and not m["ok"]     # версию не узнать — не пугаем
        if not old:
            self.module_warn = None
            return
        if not AWG31_KEYS.search(srv.read_file(srv.conf_path) or ""):
            self.module_warn = None
            return
        self.module_warn = m["version"] or "?"
        if self._module_warned != (t.key, self.module_warn):
            self._module_warned = (t.key, self.module_warn)
            self.event("warn", Msg("ev.kernel_old", version=self.module_warn, min=KERNEL_MIN))

    def engine_pending(self) -> bool:
        """Чем запускать выходы, пока не ясно: модуль 3.x загружен, выходы идут за сервером, а его интерфейса
        ещё нет (контейнер только что перезапущен). Запуск сейчас поднял бы их на amneziawg-go, а следующий
        проход, увидев сервер на модуле, пересоздал бы на модуле — два запуска вместо одного. Интерфейс есть,
        но тип не распознан — не ждём: выходы идут на amneziawg-go, как раньше. Здесь срока нет: сколько ждать и кому, решает
        _sync_upstreams — работающий выход из-за него не перезапускается."""
        return (not config.DRY_RUN and config.EXIT_ENGINE == "auto" and not self.kernel_fallback
                and self.server_engine is None and not getattr(self, "_srv_iface", True)
                and self.module_info()["ok"])

    def _prefetch_hosts(self, wanted: dict, now: float) -> None:
        """Имена из Endpoint выходов (wanted), которые этот проход будет запускать, разбираются разом
        (`awgconf.resolve_many`): по очереди каждое неразрешимое имя держало бы проход — а с ним блокировку
        движка, выдачу конфигов и личные страницы клиентов — по RESOLVE_TIMEOUT секунд. Одно имя разбирает
        сам `_start_up`, как раньше."""
        self._pre, self._pre_failed = {}, set()
        if config.DRY_RUN:
            return
        hosts = set()
        for uid, u in wanted.items():
            f = self._up_fail.get(uid)
            if uid in self.rt or (f and now < f["next"]):
                continue
            try:
                pc = self.parsed(u)
            except awgconf.ConfigError:
                continue
            if not pc.endpoint:
                continue
            # имя прокси SOCKS5 тоже: socks.resolve в _start_socks иначе разбирал бы его отдельно
            host = pc.socks["host"] if pc.kind == "socks5" else awgconf.split_endpoint(pc.endpoint)[0]
            try:
                ipaddress.ip_address(host)
            except ValueError:
                hosts.add(host)
        if len(hosts) > 1:
            self._pre = awgconf.resolve_many(sorted(hosts), awgconf.RESOLVE_TIMEOUT)
            self._pre_failed = hosts - set(self._pre)

    def _kernel_failed(self, ifn: str, err, conf: bool = False, cause: Msg | None = None) -> None:
        """conf — модуль создал интерфейс, но не принял конфиг выхода (amneziawg-go его принял): в тексте
        только причина («Invalid argument»), без команды — иначе человек ищет файл конфига, которого нет.
        cause — что именно в I1–I5 модуль не примет (cps.kernel_problem): тогда оно и показывается."""
        if conf and isinstance(err, str):
            err = err.split(": ", 1)[-1]
        self.kernel_fallback = {"error": cause or err, "at": time.time(), "iface": ifn, "conf": conf}
        if cause is not None:
            self.event("warn", Msg("ev.kernel_conf_i", iface=ifn, error=err, cause=cause))
        else:
            self.event("warn", Msg("ev.kernel_conf" if conf else "ev.kernel_fallback", iface=ifn, error=err))

    def _setconf(self, t: system.Target, ifn: str, setconf: str, tool: str = "awg") -> None:
        path = os.path.join(RUN_DIR, f"{ifn}.conf")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(setconf)
        try:
            t.ns([tool, "setconf", ifn, path])
        finally:
            if not config.DRY_RUN:
                os.remove(path)

    @staticmethod
    def _v6_route(t: system.Target, ip: str) -> None:
        """Выход по адресу IPv6: есть ли до него путь в сети сервера AWG. У сети Docker контейнера
        Amnezia по умолчанию IPv6 нет, и туннель без проверки висел бы «без связи» (issue #20).
        Смотрим сам маршрут, а не режим: у кого IPv6 в Docker включён, выход работает."""
        if ":" not in ip:
            return
        p = t.ns(["ip", "-6", "route", "get", ip], check=False, timeout=10)
        if p.returncode != 0:
            raise system.SysError(Msg("sys.no_v6_container" if t.kind == "container" else "sys.no_v6_route",
                                      ip=ip))

    def _start_socks(self, t: system.Target, r: UpRT, pc: awgconf.UpstreamConf) -> None:
        """Выход SOCKS5: адрес прокси (имя разбирает панель) и умеет ли ядро его дорогу. Соединения ведёт общая программа — она
        узнает о выходе в этом же проходе (_sync_sox)."""
        if config.DRY_RUN:
            return
        host = pc.socks["host"]
        if host in getattr(self, "_pre_failed", ()):   # уже ждали его в _prefetch_hosts
            raise system.SysError(Msg("socks.resolve", host=host))
        try:
            ip = getattr(self, "_pre", {}).get(host) or socks.resolve(host)
        except socks.SocksError as e:
            raise system.SysError(e.msg) from None
        self._v6_route(t, ip)
        self._start_road(r, pc, host, ip)
        why = self.sox_probe(t)
        if why not in ("reject", "drop"):
            raise system.SysError(Msg("sys.socks_start_failed", detail=why))
        r.socks_ip = ip

    def _links(self, t: system.Target, up: bool = False) -> set[str] | None:
        """Интерфейсы сети сервера (up — только поднятые); None — не узнать (демо, `ip` завис или ответил ошибкой): тогда живость
        туннелей по ним не проверяется. Зависший `ip` (что-то зависло в ядре) обрывал проход каждый раз — здоровье выходов не
        обновлялось, и умерший выход не уходил на резерв (Л3.06): его зависание — как ошибка чтения. Ошибка и пустой ответ —
        «не узнать», а не «интерфейсов нет»: в сети всегда есть хотя бы lo, а все выходы перезапускались разом (Я4а.07)."""
        if config.DRY_RUN:
            return None
        try:
            p = t.ns(["ip", "-j", "link", "show"], check=False, timeout=10)
        except subprocess.TimeoutExpired:
            log.warning("ip link show: no answer in 10 s")
            return None
        try:
            got = json.loads(p.stdout or "[]") if p.returncode == 0 else []
        except ValueError:
            got = []
        if not got:
            log.warning("ip link show: %s", (p.stderr or p.stdout or "an empty answer").strip()[-200:])
            return None
        return {x["ifname"] for x in got if not up or "UP" in x.get("flags", ("UP",))}

    def exit_ports_known(self, st: dict) -> None:
        """Порты обратных выходов — в общую проверку портов (wginput.EXIT_PORTS): каждым проходом и сразу после сохранения выхода."""
        from .. import wginput
        wginput.EXIT_PORTS = frozenset(revexit.ports(st, self.parsed))

    def exit_ports_held(self) -> set[int]:
        """Порты хоста, которые сейчас держат туннели обратных выходов."""
        return {r.port for r in self.rt.values() if r.rev and r.port}

    def exit_ports_free(self, st: dict, servers=()) -> None:
        """Восстановление из копии (st — уже новое состояние): туннели обратных выходов, которых в нём нет или порт другой, и тех,
        чей порт берёт сервер протокола (servers), — прочь сразу, а не следующим проходом: сервер из копии поднимается раньше него, и
        на занятом порту не поднялся бы (Щ2.04). Клиенты выхода до прохода — в отказ (unreachable в его таблице)."""
        stay = {u["id"]: p for u in st["upstreams"] if u.get("enabled", True) and (p := revexit.listen_port(u, self.parsed))}
        for uid, r in list(self.rt.items()):
            if r.rev and r.port and (stay.get(uid) != r.port or r.port in servers):
                log.info("restore: the tunnel of the reverse exit %s leaves port %s", uid, r.port)
                try:
                    self._stop_up(uid)
                except Exception as e:  # noqa: BLE001 — `ip` не ответил: порт, может быть, занят, но копия восстановится целиком
                    log.warning("restore: the reverse exit %s: %s", uid, e)
        self.exit_ports_known(st)

    def _sync_upstreams(self, t: system.Target, st: dict) -> None:
        self.exit_ports_known(st)
        wanted = {u["id"]: u for u in st["upstreams"] if u.get("enabled", True)}
        for uid in list(self.rt):
            r = self.rt[uid]
            if uid not in wanted or wanted[uid]["num"] != r.num or r.target_key != t.key:
                self._stop_up(uid)
        for uid in list(self._up_fail):
            if uid not in wanted:
                self._up_fail.pop(uid, None)
        links = self._links(t, up=True)         # выключенный (`ip link set … down`) — упал, как и удалённый: сам он не поднимется (Я4а.08)
        now = time.time()
        eng = self.exit_engine()
        wait_engine = self.engine_pending()
        # ждать сервер — не дольше, чем ждёт любой новый выход: он может не встать вовсе (испорчен файл, сбой модуля), а выход нужен и
        # клиентам WireGuard и SOCKS5. Дольше — незапущенные идут на amneziawg-go, а встанет сервер на модуле — перейдут сами (Я4а.19)
        if not wait_engine:
            self._wait_since = None
        elif getattr(self, "_wait_since", None) is None:
            self._wait_since = clock()
        late = wait_engine and clock() - self._wait_since >= CONNECTING_SECS
        self._waiting = set()                       # выходы на движке AmneziaWG, которые этот проход не запустил, ожидая сервер
        plan = {}                                   # выход → (конфиг, метка адреса, движок): раньше имён — кому их разбирать
        for uid, u in wanted.items():
            try:
                pc = self.parsed(u)
                mark = self.exit_mark(st, u)
                plan[uid] = pc, mark, self.up_engine(t, pc, eng) if pc.kind == "awg" else None
            except (awgconf.ConfigError, system.SysError) as e:
                self.health[uid] = {"state": "error", "error": e.msg}
        # кто ждёт сервер, тому разбирать имя незачем; выходы WireGuard и SOCKS5 его не ждут
        waits = {uid for uid, (pc, _, how) in plan.items() if wait_engine and pc.kind == "awg" and how != "wg"}
        self._prefetch_hosts({uid: wanted[uid] for uid in plan if late or uid not in waits}, now)
        for uid, (pc, mark, how) in plan.items():
            u = wanted[uid]
            h = self.up_hash(pc, mark)              # с другого адреса — другой туннель
            sig = f"{h}|{t.key}"
            f = self._up_fail.get(uid)
            if f and f["sig"] != sig:
                self._up_fail.pop(uid, None)            # настройки или сервер сменились — пробуем сразу
                f = None
            r = self.rt.get(uid)
            alive = bool(r) and (r.kind == "socks5" or links is None or r.iface in links) and \
                (r.proc is None or r.proc.poll() is None)
            if r and alive and f and now - r.started >= FLAP_SECS:
                self._up_fail.pop(uid, None)            # туннель держится — счёт неудач сначала
                f = None
            if r and pc.kind == "awg" and r.engine != how and alive and uid not in waits:
                # выбрали другой движок — перезапуск на нём. Сервер AmneziaWG как раз включают или перезапускают (waits) — движок ещё не
                # известен: живой туннель работает дальше, иначе его клиенты сидели бы без связи дважды (тестовый VPS: 6–30 с)
                self._stop_up(uid)
                r = None
            if r and (r.conf_hash != h or not alive):
                if not alive:
                    if not f:
                        self.event("warn", Msg("ev.tunnel_down", iface=r.iface, name=u["name"]))
                    if now - r.started < FLAP_SECS:
                        # процесс туннеля падает сразу после запуска — как неудачный запуск
                        f = self._failed_up(uid, sig, Msg("ev.tunnel_down", iface=r.iface, name=u["name"]),
                                            u, quiet=True)
                self._stop_up(uid)
                r = None
            if not r:
                if f and now < f["next"]:
                    continue                            # пауза после неудачи (UP_PAUSES)
                if uid in waits and not late:
                    self._waiting.add(uid)
                    continue                            # интерфейса сервера ещё нет: см. engine_pending
                try:
                    self._start_up(t, uid, u, pc, h, mark, how)
                except Exception as e:  # noqa: BLE001
                    self._stop_up(uid)
                    self._failed_up(uid, sig, msg_of(e), u)

    def _sync_rexit_fw(self, st: dict) -> None:
        """Правило INPUT портов обратных выходов на хосте (PR #71; этап 3.1, часть 6а): сокет их туннелей слушает в сети хоста в обоих
        режимах, а файрвол хоста (ufw) звонок их сервера иначе не пропустил бы. По факту — при смене портов сразу, иначе раз в
        HOST_NAT_EVERY (ufw reload, iptables -F); портов нет — прочь. Выключенный выход порт не держит, и не запустившийся — тоже:
        порт занят чужой программой, и правило открыло бы её интернету (Щ4.09); ещё не пробовал (ждёт движка) — открыт заранее.
        Порт DNS — никогда: его не слушает и работающий (_start_up)."""
        from .. import socksbox
        from . import HOST_NAT_EVERY
        if config.DRY_RUN:
            return
        up = {uid for u in st["upstreams"] if u.get("enabled", True) and ((uid := u["id"]) in self.rt or uid not in self._up_fail)}
        want = tuple(sorted(p for p, uid in revexit.ports(st, self.parsed).items() if uid in up and p not in system.AWG_RESERVED))
        now = time.time()
        # с запуска — «правил нет»: без обратных выходов панель файрвол не трогает (остатки чужого запуска убирают откат и удаление)
        if want == getattr(self, "_rexit_fw", ()) and now < getattr(self, "_rexit_fw_at", 0):
            return
        if not want and getattr(self, "_rexit_fw", ()) == ():
            self._rexit_fw_at = now + HOST_NAT_EVERY
            return
        try:
            done = revexit.fw_sync(want)
        except Exception as e:  # noqa: BLE001 — не встало: звонок пройдёт, только если файрвола нет; следующий проход — снова
            log.warning("reverse exits: their INPUT rules: %s", e)
            self._rexit_fw = None
            return
        for line in done:
            (log.warning if line.startswith(socksbox.FW_FAILED) else log.info)("reverse exits: %s", line)
        self._rexit_fw, self._rexit_fw_at = want, now + HOST_NAT_EVERY

    def _failed_up(self, uid: str, sig: str, err, u: dict, quiet: bool = False) -> dict:
        """Неудачный запуск выхода: следующая попытка — через растущую паузу (10 с … 5 мин),
        событие — только при первой неудаче или другой ошибке, чтобы не засорять журнал и Telegram."""
        prev = self._up_fail.get(uid) or {}
        worked = _worked(self.health.get(uid)) or self._left_up().get(uid) == _sha(u.get("config") or "")
        n, now = prev.get("n", 0) + 1, time.time()
        busy = getattr(err, "key", None) == "sys.exit_port_busy"
        since = prev.get("since", now) if busy and str(prev.get("err")) == str(err) else now
        slow = prev.get("slow", 0)              # сколько пауз из UP_PAUSES уже было
        if busy and now - since < BUSY_SECS:
            pause = BUSY_PAUSE
        else:
            slow += 1
            pause = UP_PAUSES[min(slow, len(UP_PAUSES)) - 1]
        f = {"n": n, "sig": sig, "err": err, "next": now + pause, "slow": slow, "since": since}
        self._up_fail[uid] = f
        # о неудачном запуске сказано (_exit_said ниже) — встанет, придёт и «снова работает» (Ч2б2.17)
        self.health[uid] = {"state": "error", "error": err, "retry_at": f["next"], "healthy": False}
        if quiet:
            if worked:                  # «туннель упал» в журнале уже есть; что выход лёг — сказать и здесь
                self._exit_said(self.store.snapshot(), u, False)
        elif n == 1 or str(prev.get("err")) != str(err):
            self._exit_said(self.store.snapshot(), u, False, "ev.upstream_error", error=err)
        return f

    def _pass_dumps(self, t: system.Target, st: dict) -> tuple[dict | None, dict | None]:
        """Состояние всех выходов за проход одним вопросом каждого вида (а не по вопросу на выход): `awg show
        all dump` — рукопожатия и трафик выходов AmneziaWG, `wg show all dump` — выходов на WireGuard ядра (этап 3.1, часть 4),
        ответ программы выходов SOCKS5 — их счётчики и порты. None — не вышло: выход тогда спрашивается отдельно, как раньше."""
        if config.DRY_RUN or not self.rt:
            return None, None
        tools, socks_on = set(), False
        for u in st["upstreams"]:
            if u["id"] in self.rt and u.get("enabled", True):
                try:
                    socks = self.parsed(u).kind == "socks5"
                except Exception:  # noqa: BLE001
                    socks = False
                if socks:
                    socks_on = True
                else:
                    tools.add(tool_of(self.rt[u["id"]]))
        dumps = stats = None
        for tool in sorted(tools, reverse=True):    # wg — первым: ядро отвечает сразу, а amneziawg-go может и висеть
            got = self._dump_all(t, st, tool)
            if got is not None:
                dumps = {**(dumps or {}), **got}
        if socks_on and self.sox is not None:
            stats = self.sox_ask({"op": "stats"})
        return dumps, stats

    def _dump_all(self, t: system.Target, st: dict, tool: str) -> dict[str, dict] | None:
        """Общий ответ одной программы (`awg` или `wg`): зависший туннель одного движка другого не касается — и срок «спрашивать
        по одному» у каждой свой."""
        if time.time() < getattr(self, f"_{tool}_each_until", 0):
            return self._dump_each(t, st, tool)     # общий ответ недавно завис: не ждать его 10 с каждый проход
        try:
            p = t.ns([tool, "show", "all", "dump"], check=False, timeout=10)
            return system.parse_all_dump(p.stdout) if p.stdout else None
        except subprocess.TimeoutExpired:
            # завис amneziawg-go какого-то выхода (или сервера): каждый проход падал бы здесь, резерв не
            # включался бы никогда (П27). Общий ответ не говорит, какой туннель завис, — спросить каждый
            # отдельно: иначе клиенты здоровых выходов уходили на резерв, с «Напрямую» — мимо выхода (З1)
            log.warning("%s show all: no answer in 10 s%s", tool, " (a hung amneziawg-go?)" if tool == "awg" else "")
            setattr(self, f"_{tool}_each_until", time.time() + AWG_ALL_RETRY)
            return self._dump_each(t, st, tool)

    def _dump_each(self, t: system.Target, st: dict, tool: str = "awg") -> dict[str, dict]:
        """Рукопожатия каждого запущенного туннеля этой программы своим `awg show <iface> dump` — все сразу, в своих потоках, с
        общим сроком AWG_EACH_SECS: проход не растягивается на число зависших. Ответивший туннель — по своему ответу,
        зависший — без пиров (нет рукопожатия: «stale», его клиенты на резерве). Хоть один завис — проходы ещё
        AWG_ALL_RETRY спрашивают по одному, а не общим ответом (З1)."""
        ifaces = []
        for u in st["upstreams"]:
            r = self.rt.get(u["id"])
            if r is None or not u.get("enabled", True) or tool_of(r) != tool:
                continue
            try:
                if self.parsed(u).kind == "socks5":
                    continue
            except Exception:  # noqa: BLE001
                pass
            ifaces.append(r.iface)
        out: dict[str, dict] = {}
        # прошлый вопрос к туннелю ещё не кончился (awg не убить: модуль ядра в сбое, процесс в состоянии D) — нового потока
        # не начинать, туннель считается зависшим: иначе каждый проход оставлял бы поток и два канала навсегда
        busy = self.__dict__.setdefault("_awg_asking", {})

        def ask(iface: str) -> None:
            try:
                p = t.ns([tool, "show", iface, "dump"], check=False, timeout=AWG_EACH_SECS)
                out[iface] = system._parse_dump(p.stdout or "") if p.returncode == 0 else {}
            except subprocess.TimeoutExpired:
                pass                            # завис: в out нет — ниже {}
            except Exception as e:  # noqa: BLE001
                log.info("%s show %s: %s", tool, iface, e)
                out[iface] = {}
        threads = []
        for i in ifaces:
            if busy.get(i) is not None and busy[i].is_alive():
                continue
            busy[i] = threading.Thread(target=ask, args=(i,), name=f"awg-show-{i}", daemon=True)
            busy[i].start()
            threads.append(busy[i])
        end = time.monotonic() + AWG_EACH_SECS + 1
        for th in threads:
            th.join(max(0.0, end - time.monotonic()))
        hung = sorted(i for i in ifaces if i not in out)
        if hung:
            setattr(self, f"_{tool}_each_until", time.time() + AWG_ALL_RETRY)
            if hung != getattr(self, f"_{tool}_hung", []):
                log.warning("%s show: no answer from %s in %s s%s", tool, ", ".join(hung), AWG_EACH_SECS,
                            " (a hung amneziawg-go?)" if tool == "awg" else "")
        setattr(self, f"_{tool}_hung", hung)
        return {i: dict(out.get(i) or {}) for i in ifaces}

    def _update_health(self, t: system.Target, st: dict) -> None:
        now = time.time()
        dumps, stats = self._pass_dumps(t, st)
        for u in st["upstreams"]:
            uid = u["id"]
            if not u.get("enabled", True):
                self.health[uid] = {"state": "disabled"}
                self._left_up().pop(uid, None)          # включит человек — о том, что было до перезапуска панели, говорить поздно
                continue
            r = self.rt.get(uid)
            if not r and uid in getattr(self, "_waiting", ()):
                # ждёт подъёма сервера (engine_pending), а не упал: как «подключается» — блок, а не резерв, иначе с
                # резервом «Напрямую» после перезапуска контейнера сервера на модуле ядра клиенты шли бы мимо выхода
                self.health[uid] = {"state": "connecting", "waiting": True, **({"worked": True} if _worked(self.health.get(uid)) else {})}
                continue
            if not r:
                self.health.setdefault(uid, {"state": "down"})
                if self.health[uid].get("state") not in ("error",):
                    self.health[uid] = {"state": "down"}
                continue
            try:
                kind = self.parsed(u).kind
            except Exception:  # noqa: BLE001
                kind = "awg"
            if kind == "socks5":
                self._socks_health(t, u, r, now, stats, st)
                continue
            if config.DRY_RUN and self._fake and r.iface not in self._fake.handshakes:
                # в демо второй туннель «мёртвый», чтобы было видно резервирование
                self._fake.handshakes[r.iface] = now - (900 if r.num == 2 else 20)
            peers = (dumps or {}).get(r.iface)
            if peers is None:                   # нет в общем ответе — спросить сам туннель, как раньше
                try:
                    p = t.ns([tool_of(r), "show", r.iface, "dump"], check=False, timeout=10)
                    peers = system._parse_dump(p.stdout) if p.returncode == 0 else {}
                except subprocess.TimeoutExpired:
                    peers = {}
            peer = next(iter((peers or {}).values()), None)
            try:
                limit = self.parsed(u).rekey_after + 70
            except Exception:  # noqa: BLE001
                limit = 190
            hs = peer["handshake"] if peer else 0
            age = now - hs if hs else None
            alive = age is not None and age < limit
            # рукопожатие — только «программа на выходе жива»: трафик за туннелем проверяется отдельно
            chash = _sha(u.get("config") or "")
            no_traffic = alive and self._beyond(t, uid, r, now, chash) >= BEYOND_FAILS
            healthy = alive and not no_traffic
            worked = self._worked_before(uid, r, now, chash, healthy)
            if not alive and now - r.started >= RERESOLVE_AFTER and peer and not config.DRY_RUN:
                self._reresolve(t, u, r, peer, now)
            connecting = not healthy and not hs and now - r.started < CONNECTING_SECS
            if not config.DRY_RUN and (alive or peer):          # пира нет — туннель не ответил на вопрос, порт ни при чём
                self._fresh_port(t, u, r, alive, bool(hs))
            self.health[uid] = {
                "state": "up" if healthy else ("connecting" if connecting else "stale"),
                "healthy": healthy, "handshake_age": age, "iface": r.iface,
                "rx": peer["rx"] if peer else 0, "tx": peer["tx"] if peer else 0,
                "endpoint": peer["endpoint"] if peer else None, "spare": self.on_spare(u),
                "since": r.started,
                **({"error": Msg("ex.no_traffic")} if no_traffic else {}), **({"worked": True} if connecting and worked else {}),
            }
            if getattr(r, "rev", False) and alive and peer:
                self._rev_learn(st, uid, peer.get("endpoint"))
            if getattr(r, "rev", False) and not no_traffic:
                self._no_call(st, u, r, healthy, age, now, limit)
            else:
                self._exit_turn(st, u, healthy, connecting, worked, "ev.upstream_no_traffic" if no_traffic else "ev.upstream_failed")

    def _worked_before(self, uid: str, r: UpRT, now: float, chash: str, healthy: bool, checked: bool = True) -> bool:
        """Работал ли выход до этой проверки. После запуска панели — и до него (_left_up), когда своё время на подключение он уже
        получил (checked — его и проверили): сервер перезагрузился, выход не вернулся — клиенты молча шли по резерву, и не говорил об этом
        никто (Я13а.07)."""
        worked = _worked(self.health.get(uid)) or \
            checked and now - r.started >= CONNECTING_SECS and self._left_up().get(uid) == chash
        if healthy:
            self._seen_put(UP_SEEN, self._up_seen(), uid, chash)
        return worked

    def _exit_turn(self, st: dict | None, u: dict, healthy: bool, connecting: bool, worked: bool, key: str = "ev.upstream_failed") -> None:
        """Проверка выхода закончилась: работает — «снова работает» (его говорит _exit_said, и только после сказанного «лёг»); работал и
        перестал — «лёг». Пока подключается — ничего: туннель запущен заново (новый выход, правка конфига, выключили и включили,
        перезапуск контейнера), и «не отвечает» через секунду сменилось бы на «снова работает»; не подключился — скажем тогда."""
        if healthy or worked and not connecting:
            self._exit_said(st or {}, u, healthy, key)

    def _no_call(self, st: dict, u: dict, r: UpRT, healthy: bool, age, now: float, limit: float) -> None:
        """Обратный выход (PR #71): его сервер B не звонит дольше limit (как у любого выхода — «не отвечает»; и до первого звонка
        после добавления или запуска панели) — «выходной сервер не подключается», один раз на простой; позвонил — «снова работает»."""
        if healthy:
            self._exit_said(st, u, True)
            return
        silent = age if age is not None else now - r.started
        if silent >= limit and u["id"] not in self._down_told():            # на диске: и после перезапуска панели — не снова (Я13а.13)
            self._down_tell(u["id"], True)
            self.event("warn", Msg("ev.exit_no_call", name=u["name"], uid=u["id"]))

    def _exit_said(self, st: dict, u: dict, healthy: bool, key: str = "ev.upstream_failed", **p) -> None:
        """Выход лёг или снова работает — событие и уведомление. «Снова работает» — только если о простое было сказано: у нового
        выхода первое соединение — не «снова» (владелец 2026-12-26); сказано до перезапуска панели — помнится (DOWN_TOLD). Лёг — и куда ушли его клиенты: «на резервном выходе» приходило и
        тогда, когда резерв — «Блокировать» (так у нового выхода), и человек думал, что клиенты работают (Ч2б2.09)."""
        self._left_up().pop(u["id"], None)
        if healthy:
            if u["id"] in self._down_told():
                self._down_tell(u["id"], False)
                self.event("info", Msg("ev.upstream_ok", name=u["name"], uid=u["id"]))
            return
        self._down_tell(u["id"], True)
        self.event("error" if key == "ev.upstream_error" else "warn",
                   Msg(key, name=u["name"], uid=u["id"], then=self._exit_then(st or self.store.snapshot(), u), **p))

    def _down_told(self) -> set[str]:
        """Выходы, о которых сказано «лёг», «не запускается» или «не подключается», а «снова работает» — ещё нет (id; data/exits-down.json)."""
        told = self.__dict__.get("_down_ids")
        if told is None:
            try:
                with open(DOWN_TOLD) as f:
                    told = {str(k) for k in json.load(f)}
                told &= {u["id"] for u in self.store.snapshot()["upstreams"]}      # удалённые — прочь
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                told = set()
            self.__dict__["_down_ids"] = told
        return told

    def _down_tell(self, uid: str, down: bool) -> None:
        told = self._down_told()
        if (uid in told) == down:
            return
        if down:
            told.add(uid)
        else:
            told.discard(uid)
        try:
            tmp = DOWN_TOLD + ".tmp"
            with open(tmp, "w") as f:
                json.dump(sorted(told), f)
            os.replace(tmp, DOWN_TOLD)
        except OSError as e:
            log.info("exits-down: %s", e)                 # не записалось — помнится до перезапуска панели

    def _exit_then(self, st: dict, u: dict) -> Msg:
        """Куда сейчас идут клиенты лежащего выхода: через другой выход, напрямую, никуда. Считать от его резерва и после того, как
        записано, что он лежит: иначе ответом был бы он сам — и у двух выходов, которые стоят резервом друг у друга."""
        fb = u.get("fallback") or "direct"
        to = self.resolve(fb, st)
        if to == "block":
            return Msg("ev.then_block" if fb == "block" else "ev.then_none")
        if isinstance(to, int):
            return Msg("ev.then_via", to=next((x["name"] for x in st["upstreams"] if x["num"] == to), "?"))
        return Msg("ev.then_direct")

    def _beyond_seen(self) -> dict[str, str]:
        """Выходы, за которыми интернет хоть раз отвечал: uid → хеш конфига (data/beyond-seen.json, переживает
        перезапуск панели — выход, который лёг до перезапуска, по-прежнему уходит на резерв)."""
        if self.__dict__.get("_beyond_ok") is None:
            self.__dict__["_beyond_ok"] = _seen_from(BEYOND_SEEN)
        return self.__dict__["_beyond_ok"]

    def _up_seen(self) -> dict[str, str]:
        """Выходы, которые хоть раз работали: uid → хеш конфига (data/exits-up.json)."""
        if self.__dict__.get("_up_ok") is None:
            self.__dict__["_up_ok"] = _seen_from(UP_SEEN)
        return self.__dict__["_up_ok"]

    def _left_up(self) -> dict[str, str]:
        """Выходы, которые работали, когда панель остановилась, и о которых с её запуска ещё ничего не сказано: uid → хеш конфига. О
        лежавших уже сказано (_down_told). beyond-seen — ради панели, обновлённой с прежнего выпуска: exits-up у неё ещё нет."""
        if self.__dict__.get("_left") is None:
            told = self._down_told()
            self.__dict__["_left"] = {k: v for k, v in {**self._beyond_seen(), **self._up_seen()}.items() if k not in told}
        return self.__dict__["_left"]

    def _seen_put(self, path: str, seen: dict[str, str], uid: str, chash: str) -> None:
        """Запомнить о выходе с этим конфигом — в памяти и в файле path; удалённые выходы — прочь."""
        if seen.get(uid) == chash:
            return
        with _seen_lock:
            seen[uid] = chash
            try:
                ids = {u["id"] for u in self.store.snapshot().get("upstreams") or []}
                for k in [k for k in seen if k not in ids and k != uid]:
                    del seen[k]
            except Exception:  # noqa: BLE001
                pass
            try:
                with open(path + ".tmp", "w") as f:
                    json.dump(seen, f)
                os.replace(path + ".tmp", path)
            except OSError as e:
                log.info("%s: %s", os.path.basename(path), e)           # не записалось — помнится до перезапуска панели

    def _rev_seen(self) -> dict[str, str]:
        """Обратные выходы: uid → откуда их сервер звонил в последний раз (data/rexit-seen.json: переживает перезапуск панели, а
        amneziawg-go — нет)."""
        seen = self.__dict__.get("_rev_ok")
        if seen is None:
            try:
                with open(REV_SEEN) as f:
                    seen = {str(k): str(v) for k, v in json.load(f).items()}
            except (OSError, ValueError, AttributeError):
                seen = {}
            self.__dict__["_rev_ok"] = seen
        return seen

    def _rev_learn(self, st: dict, uid: str, ep) -> None:
        """Сервер обратного выхода на связи с адреса ep — запомнить (на диск — только когда адрес сменился)."""
        seen = self._rev_seen()
        if not revexit.seen_ok(ep) or seen.get(uid) == ep:
            return
        seen[uid] = ep
        ids = {u.get("id") for u in st.get("upstreams") or () if isinstance(u, dict)}
        for k in [k for k in seen if k not in ids]:
            del seen[k]
        try:
            tmp = REV_SEEN + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)        # адреса чужих серверов — не всем
            with os.fdopen(fd, "w") as f:
                json.dump(seen, f)
            os.replace(tmp, REV_SEEN)
        except OSError as e:
            log.info("rexit-seen: %s", e)                 # не записалось — помнится до перезапуска панели

    def _beyond(self, t: system.Target, uid: str, r: UpRT, now: float, chash: str = "") -> int:
        """Неудач подряд у проверки за туннелем этого запуска выхода; новая — в фоне раз в BEYOND_EVERY, у лежащего — в BEYOND_DOWN (пока
        идёт — в силе прежний итог). Неудача переходит порог или удача после неё — проход сразу. За выходом с этим конфигом
        интернет ещё ни разу не отвечал — 0 (выход в сеть без интернета работает по рукопожатию, как до 1.26.0). Первая — когда стоят
        правила с этим туннелем: соединение, начатое до них, идёт без подмены адреса и не оживает, сколько ни повторяй, — первая проверка
        не проходила никогда, а следующая — через минуту (стенд чата 4б исправлений Я)."""
        known = self._beyond_seen().get(uid) == chash
        res = getattr(self, "_beyond_res", {}).get(uid)
        if res and res.get("since") != r.started:
            res = None                                    # туннель запущен заново — счёт с начала
        busy = self.__dict__.setdefault("_beyond_busy", set())
        # лежит — спрашивать чаще; выход в сеть без интернета не лежит, а неудачи у него копятся всегда
        every = BEYOND_DOWN if known and res and res["fails"] >= BEYOND_FAILS else BEYOND_EVERY
        if config.DRY_RUN or uid in busy or not r.ruled or (res and now - res["at"] < every):
            return res["fails"] if res and known else 0
        busy.add(uid)
        mark, since, fails = nftgen.mark_for(r.num), r.started, res["fails"] if res else 0

        def run():
            ok = False
            try:
                ok = netns.inside(t.pid, lambda: probe.beyond(mark=mark), 30)["ok"]
            except Exception as e:  # noqa: BLE001  — нет сети сервера, проверка не ответила: не прошло
                log.info("exit %s beyond the tunnel: %s", uid, e)
            # итог и «проверка идёт» — раньше всего остального: сорвись оно, выход остался бы без проверок до перезапуска панели (Я4а.05)
            n = 0 if ok else fails + 1
            self.__dict__.setdefault("_beyond_res", {})[uid] = {"fails": n, "at": time.time(), "since": since}
            busy.discard(uid)
            if known and (n >= BEYOND_FAILS) != (fails >= BEYOND_FAILS):
                self.trigger()                            # выход лёг или ожил — пересчитать правила сразу
            if ok:
                self._seen_put(BEYOND_SEEN, self._beyond_seen(), uid, chash)
        threading.Thread(target=run, name=f"beyond-{uid}", daemon=True).start()
        return fails if known else 0

    def _watch_connecting(self) -> None:
        """Поток: выходы AWG, которые только что запущены и ещё не ответили («подключается»). Их клиенты в блоке
        (resolve), а следующий проход — через RECONCILE_INTERVAL: столько клиенты были бы без связи. Каждые
        HANDSHAKE_POLL смотрим рукопожатие таких выходов и будим проход, как только выход ответил или кончились
        CONNECTING_SECS (тогда его клиенты идут на резерв). Нет таких выходов — только просмотр словаря."""
        while not self.stop_ev.wait(HANDSHAKE_POLL):
            try:
                if self._connecting_due(self.target, time.time()):
                    self.trigger()
            except Exception as e:  # noqa: BLE001
                log.info("connecting exits: %s", e)

    def _connecting_due(self, t: system.Target | None, now: float) -> bool:
        """Есть ли «подключающийся» выход AWG, который уже ответил или чей срок вышел (нужен проход)."""
        if t is None:
            return False
        for uid, r in list(self.rt.items()):
            h = self.health.get(uid) or {}
            if h.get("state") != "connecting" or h.get("kind") == "socks5" or h.get("since") != r.started:
                continue                    # SOCKS5 будит проход сам (проверка прокси); since — тот же запуск
            if now - r.started >= CONNECTING_SECS:
                return True
            p = t.ns([tool_of(r), "show", r.iface, "latest-handshakes"], check=False, timeout=5)
            for line in (p.stdout or "").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit() and int(parts[1]) > 0:
                    return True
        return False

    def _reresolve(self, t: system.Target, u: dict, r: UpRT, peer: dict, now: float) -> None:
        """Выход с именем в Endpoint не отвечает (peer["endpoint"] — к какому адресу он подключается): разбираем имя заново и, если адрес сменился,
        меняем его без перезапуска — у туннеля _move_road, прокси SOCKS5 узнает программа выходов в следующем проходе. Работающий не
        трогаем: сбой DNS или подменённый ответ не должны уводить живой выход на чужой адрес.
        Разбор идёт в фоне, чтобы не задерживать цикл, и не чаще раза в RERESOLVE_EVERY."""
        uid = u["id"]
        if now - r.reresolved < RERESOLVE_EVERY or uid in self._rr_busy or u.get("spare"):     # с запасным — свой присмотр (spare.py)
            return
        try:
            pc = self.parsed(u)
        except awgconf.ConfigError:
            return
        if not pc.endpoint:
            return
        host, port = awgconf.split_endpoint(pc.endpoint)
        try:
            ipaddress.ip_address(host)
            return                                  # в конфиге адрес, а не имя — разбирать нечего
        except ValueError:
            pass
        r.reresolved = now
        self._rr_busy.add(uid)

        def run():
            try:
                ip = awgconf.resolve_host(host)
                addr = awgconf.hostport(ip, port)
                cur = peer.get("endpoint")
                if cur == addr:
                    return
                # имя стало указывать только на IPv6, а пути туда нет: адрес не меняем. Только журнал —
                # проверка идёт раз в RERESOLVE_EVERY, событие с уведомлением повторялось бы каждую минуту
                self._v6_route(t, ip)
                with self.lock:                 # не посреди прохода: адрес, метка и отпечаток выхода меняются вместе
                    if self.rt.get(uid) is not r:
                        return
                    self.__dict__.setdefault("_ep_ip", {})[host] = ip
                    mark = self.exit_mark(self.store.snapshot(), u)
                    if pc.kind == "socks5":
                        r.socks_ip, r.mark, r.conf_hash = ip, mark, self.up_hash(pc, mark)
                        self._socks_res.pop(uid, None)          # прежний ответ — о прежнем адресе: проверить сразу
                        self.trigger()
                    else:
                        self._move_road(t, r, pc, addr, mark)
                        r.conf_hash = self.up_hash(pc, mark)
                self.event("info", Msg("ev.endpoint_changed", name=u["name"], host=host,
                                       old=cur or "—", new=addr))
            except Exception as e:  # noqa: BLE001
                log.info("reresolve %s: %s", host, e)
            finally:
                self._rr_busy.discard(uid)
        threading.Thread(target=run, name=f"reresolve-{uid}", daemon=True).start()

    def _socks_health(self, t: system.Target, u: dict, r: UpRT, now: float, stats: dict | None = None,
                      st: dict | None = None) -> None:
        """Выход SOCKS5 работает, если его держит программа выходов (sox_alive) и недавняя проверка прокси прошла.
        Проверка идёт в фоне раз в минуту, чтобы не задерживать цикл. Неудача после удачи (или первая после запуска
        панели) сразу повторяется через CHECK_RETRY с, и выход лежит только после двух неудач подряд: купленные прокси
        иногда не отвечают на одно соединение из многих, и одна такая неудача уводила клиентов на резерв на минуту, с
        «Напрямую» — мимо выхода (Л3.13). Пока идёт повтор, в силе прежний результат."""
        uid = u["id"]
        if config.DRY_RUN:
            self._socks_res[uid] = {"ok": r.num != 2, "ms": 35, "at": now,
                                    "error": None if r.num != 2 else Msg("socks.timeout")}
        res = self._socks_res.get(uid)
        if (not res or now - res["at"] >= (socks.CHECK_EVERY if res["ok"] else socks.CHECK_DOWN)) and uid not in self._socks_busy:
            # с того же адреса, с которого к прокси подключается программа (1.25.0); заодно — понимает ли он рукопожатие одной
            # отправкой
            conf = {**self.parsed(u).socks, "burst": True, **({"mark": r.mark} if getattr(r, "mark", 0) else {})}
            self._socks_busy.add(uid)

            ip = r.socks_ip if not config.DRY_RUN else None

            def run(uid=uid, conf=conf, ip=ip, prev=res):
                got = None
                try:
                    # из сети сервера AWG, как сама программа: из сети панели прокси может быть виден иначе
                    ask = lambda: socks.check_in(t, conf, ip) if ip else socks.check(conf)
                    got = ask()
                    if not got["ok"] and (prev is None or prev["ok"]):
                        time.sleep(socks.CHECK_RETRY)
                        got = ask()
                    self._socks_res[uid] = got
                finally:
                    self._socks_busy.discard(uid)
                    learned = got.get("burst") if got else None         # None — не узнать: как было
                    if got and got.get("ok") and "burst" in got:
                        # …но не раз за разом: такой прокси пачку не понимает, а «понимает» осталось от прежнего (Щ2.14)
                        r.burst_odd = r.burst_odd + 1 if learned is None else 0
                        learned = False if r.burst_odd >= BURST_ODD else learned
                    news = learned is not None and learned != r.burst
                    if news:
                        r.burst = learned
                    ok = bool((self._socks_res.get(uid) or {}).get("ok"))
                    if news or ok != bool((self.health.get(uid) or {}).get("healthy")):
                        self.trigger()      # состояние изменилось — пересчитать правила сразу
            threading.Thread(target=run, name=f"socks-{uid}", daemon=True).start()
        alive = config.DRY_RUN or self.sox_alive(uid, r, stats)
        healthy = bool(alive and res and res["ok"] and now - res["at"] < socks.CHECK_FRESH)
        if res and not res["ok"] and now - r.started >= RERESOLVE_AFTER and r.socks_ip:
            # у прокси, заданного именем, сменился адрес
            self._reresolve(t, u, r, {"endpoint": awgconf.hostport(r.socks_ip, self.parsed(u).socks["port"])}, now)
        worked = self._worked_before(uid, r, now, _sha(u.get("config") or ""), healthy, bool(res))
        mine = ((stats or {}).get("exits") or {}).get(uid) or {}        # байты данных с запуска программы: к клиентам и от них
        rx, tx = mine.get("down", 0), mine.get("up", 0)
        udp = self._socks_udp(t, uid, r, now) if healthy else None
        state = "up" if healthy else ("connecting" if not res and now - r.started < CONNECTING_SECS else "stale")
        self.health[uid] = {"state": state, "healthy": healthy, "iface": r.iface, "since": r.started, "udp": udp,
                            "kind": "socks5", "check_age": now - res["at"] if res else None,
                            "latency_ms": res["ms"] if res else None,
                            "error": res["error"] if res and not res["ok"] else
                            (None if alive else self.sox_error or Msg("socks.tunnel_down")),
                            "rx": rx, "tx": tx, **({"worked": True} if state == "connecting" and worked else {})}
        self._exit_turn(st, u, healthy, state == "connecting", worked)

    def _socks_udp(self, t: system.Target, uid: str, r: UpRT, now: float) -> bool | None:
        """Проходит ли UDP через выход SOCKS5 (None — ещё не знаем); проверка — в фоне, первая сразу, потом раз в UDP_EVERY,
        с меткой выхода, как трафик клиентов (probe.udp_only)."""
        res = self.__dict__.setdefault("_udp_res", {}).get(uid)
        if res and res.get("since") != r.started:
            res = None                                    # выход запущен заново (другой прокси) — проверить снова
        busy = self.__dict__.setdefault("_udp_busy", set())
        if config.DRY_RUN:
            return True
        if uid not in busy and (not res or now - res["at"] >= UDP_EVERY):
            busy.add(uid)
            mark, since = nftgen.mark_for(r.num), r.started

            def run():
                udp = None
                try:
                    udp = netns.inside(t.pid, lambda: probe.udp_only(mark=mark), 30)["udp"]
                except Exception as e:  # noqa: BLE001
                    log.info("exit %s udp: %s", uid, e)
                finally:
                    if isinstance(udp, bool):
                        self._udp_res[uid] = {"udp": udp, "at": time.time(), "since": since}
                    busy.discard(uid)
            threading.Thread(target=run, name=f"udp-{uid}", daemon=True).start()
        return res["udp"] if res else None

    # ------------------------------------------------- трафик по выходам
    def _own_traffic(self) -> set[str]:
        """Клиенты без счётчика VPN — пользователи SOCKS5 (решения Ч, Ч3б.07): их итоги, лимиты и «90 %» — из таблиц учёта и
        посредника (Traffic._add_out), а не из `awg show`."""
        return {c["public_key"] for c in self.led if c.get("proto") == "socks"}

    def _account(self, t: system.Target, st: dict) -> None:
        """Счётчики таблицы учёта → traffic. Ошибка здесь не мешает маршрутизации:
        учёт выключается, и через час (или при смене цели) пробуем снова."""
        now = time.time()
        if self.acct_state == "off" and self._acct_key == t.key and now < self._acct_retry:
            return
        fresh = False
        self._sox_lost(st)                    # раньше счётчиков ядра: выброшенное программой в них уже есть
        p = t.ns(["nft", "-j", "list", "table", "ip", nftgen.ACCT_TABLE], check=False, timeout=20)
        counters, data = None, {}
        if p.returncode == 0:
            try:
                data = json.loads(p.stdout or "{}")
                counters = nftgen.parse_acct(data, system.client_ifaces(t))
            except ValueError:
                counters = None
        if counters is None:
            path = os.path.join(RUN_DIR, "acct.nft")
            with open(path, "w") as f:
                f.write(nftgen.acct_ruleset(system.client_ifaces(t)))
            r = t.ns(["nft", "-f", path], check=False, timeout=60)
            if r.returncode != 0:
                err = (r.stderr or r.stdout or "").strip()[-300:]
                if self.acct_state != "off":
                    log.warning("exit traffic accounting is off: %s", err)
                    self.event("warn", Msg("ev.acct_off", error=err))
                self.acct_state, self.acct_error = "off", err
                self._acct_key, self._acct_retry = t.key, now + 3600
                return
            counters, fresh = {}, True
            self._lost["outs"].clear()
        self.acct_state, self.acct_error, self._acct_key = "ok", None, t.key
        self._acct_sox(t, data if not fresh else {}, now)
        by_num = {u["num"]: u["id"] for u in st["upstreams"]}
        pfx = config.IFACE_PREFIX

        def out_of(ifn: str):
            if ifn.startswith(pfx) and ifn[len(pfx):].isdigit():
                return by_num.get(int(ifn[len(pfx):]))   # выход удалён — не считаем
            return "direct"
        pk_of = self.pk_by_ip()
        self.traffic.update_outs(counters, out_of, pk_of, fresh=fresh, now=now, own=self._own_traffic(), lost=self._lost["outs"])

    def _acct_sox(self, t: system.Target, data: dict, now: float) -> None:
        """Есть выход SOCKS5 — в таблице учёта и его цепочки (nftgen.acct_sox): его соединения кончаются на самом сервере."""
        ifs = system.client_ifaces(t)
        if not self.sox_runs() or nftgen.acct_has_sox(data, ifs) or now < getattr(self, "_acct_sox_retry", 0.0):
            return
        path = os.path.join(RUN_DIR, "acct-sox.nft")
        with open(path, "w") as f:
            f.write(nftgen.acct_sox(ifs))
        r = t.ns(["nft", "-f", path], check=False, timeout=60)
        if r.returncode != 0:
            self._acct_sox_retry = now + 3600
            log.warning("traffic of SOCKS5 exits is not counted: %s", (r.stderr or r.stdout or "").strip()[-300:])

    # ------------------------------------------------- трафик по правилам (1.24.0)
    def rule_keys(self, st: dict):
        """(ip, номер правила) → (ключ у клиента, ключ итога) | None. Номер — место правила среди включённых правил
        клиента со списками (как в _policies); RULE_DEFAULT_SLOT — его «По умолчанию» (в итог «По умолчанию» его протокола,
        traffic.general_default, — только у клиента с общими правилами и общим выходом). Итоги правил — только по общим правилам: свои правила клиента
        начинаются с копии общих с теми же id, и их трафик иначе попал бы в итог общего правила. Правила клиента
        берутся из настроек сейчас: после перестановки правил открытые соединения ещё со старым номером — их остаток
        уйдёт в правило, которое теперь на этом месте."""
        cache: dict[str, tuple | None] = {}
        pk_of = self.pk_by_ip()

        def of(ip: str, slot: int):
            if ip not in cache:
                pk = pk_of.get(ip)
                pol = self.policy_for(st, pk) if pk else None
                own = groups.rec(st, pk).get("rules_mode") == "custom" if pk else False
                cache[ip] = (pol["rules"], not own, None if pol["custom"] else traffic.general_default(pol["proto"])) if pol else None
            c = cache[ip]
            if not c:
                return None
            rules, general_rules, general = c
            if slot == config.RULE_DEFAULT_SLOT:
                return traffic.CLIENT_DEFAULT, general
            rid = rules[slot].get("id") if 0 <= slot < len(rules) else None
            return (rid, rid if general_rules else None) if rid else None
        return of

    def rule_slots(self, st: dict) -> list[int]:
        """Номера правил, которые сейчас могут стоять в метках: от 0 до наибольшего числа правил у клиента и «По
        умолчанию» (строки таблицы awgr_racct)."""
        n = max([len(self.policy_for(st, "@" + p)["rules"]) for p in protos.PROTOS]
                + [len(self.policy_for(st, c["public_key"])["rules"]) for c in self.led if c.get("ip")])
        return [*range(min(n, config.RULE_DEFAULT_SLOT)), config.RULE_DEFAULT_SLOT]

    def _account_rules(self, t: system.Target, st: dict) -> None:
        """Счётчики таблицы awgr_racct → трафик по правилам. Таблица ставится, когда её нет и когда меняется число
        номеров правил (цепочки — заново, наборы со счётчиками остаются). Ошибка не мешает маршрутизации: учёт по
        правилам выключается, через час — снова."""
        if not self.labels_on():
            self.racct_state = "off" if getattr(self, "_labels", None) is False else None
            return
        now = time.time()
        if self.racct_state == "off" and getattr(self, "_racct_key", None) == t.key and \
                now < getattr(self, "_racct_retry", 0):
            return
        p = t.ns(["nft", "-j", "list", "table", "ip", nftgen.RACCT_TABLE], check=False, timeout=20)
        counters = None
        if p.returncode == 0:
            try:
                counters = nftgen.parse_racct(json.loads(p.stdout or "{}"), system.client_ifaces(t))
            except ValueError:
                counters = None
        want = (t.key, tuple(system.client_ifaces(t)), tuple(self.rule_slots(st)), bool(self.sox_runs()))
        fresh = p.returncode != 0               # таблицы не было: всё в её счётчиках — новый трафик
        if counters is None or getattr(self, "_racct_slots", None) != want:
            path = os.path.join(RUN_DIR, "racct.nft")
            with open(path, "w") as f:
                f.write(nftgen.racct_ruleset(list(want[1]), want[2], want[3]))
            r = t.ns(["nft", "-f", path], check=False, timeout=60)
            if r.returncode != 0:
                err = (r.stderr or r.stdout or "").strip()[-300:]
                if self.racct_state != "off":
                    log.warning("rule traffic accounting is off: %s", err)
                    self.event("warn", Msg("ev.racct_off", error=err))
                self.racct_state = "off"
                self._racct_key, self._racct_retry = t.key, now + 3600
                return
            self._racct_slots = want
            if counters is None:
                counters = {}
                self._lost["rules"].clear()
        self.racct_state = "ok"
        pk_of = self.pk_by_ip()
        self.traffic.update_rules(counters, self.rule_keys(st), pk_of, fresh=fresh, now=now, own=self._own_traffic(), lost=self._lost["rules"])

    @staticmethod
    def quota_target(u: dict) -> str | None:
        """Куда идёт трафик выхода, когда его квота исчерпана: 'direct' | 'block' | 'up:<id>';
        None — только уведомить. 'fallback' — значение из первых сборок 1.3.0: как резерв."""
        qa = u.get("quota_action") or "notify"
        if qa == "notify":
            return None
        if qa == "fallback":
            return u.get("fallback") or "direct"
        return qa

    def over_quota(self, u: dict) -> bool:
        """Месячная квота выхода исчерпана и трафик должен уйти на выход из quota_target."""
        q = u.get("quota")
        return bool(q) and self.quota_target(u) is not None and \
            self.traffic.out_used(u["id"]) >= q

    def _rule_quotas(self, st: dict) -> None:
        """События месячных лимитов правил (1.24.0): 90 %, исчерпан, новый месяц — как у выходов (_exit_quotas).
        Отметки — в самом правиле (quota_hit, quota_warned), чтобы не повторять событие после перезапуска панели.
        Свои правила клиента считаются по его трафику, в событии — и имя клиента."""
        if self.racct_state != "ok":
            return
        mk = month_key()
        patches: dict[tuple, dict] = {}
        names = {c["public_key"]: c.get("name") or c.get("ip") or c["public_key"][:8] for c in self.clients}
        names.update({cid: g["name"] for cid, g in (st.get("groups") or {}).items()})
        over = []               # лимит кончился сейчас, и трафик уходит: начатые соединения закрыть (limit_reached)
        found = [(None, r) for r in st["routing"]["rules"]]
        for pk, cp in st["clients"].items():
            if cp.get("rules_mode") == "custom":
                found += [(pk, r) for r in cp.get("rules") or []]
        for pk, r in found:
            q = r.get("quota")
            if not q or not r.get("id"):
                continue
            used = self.rule_used(st, r, pk, pk is not None)
            gb = float(f"{q / limits.GB:.3g}")
            name = r.get("comment") or ", ".join(r.get("lists") or [])
            if pk:
                name = f"{names.get(pk, pk[:8])}: {name}"
            to = r.get("quota_action") or "notify"
            p = {}
            if used >= q and r.get("quota_hit") != mk:
                p["quota_hit"] = p["quota_warned"] = mk
                if to != "notify":
                    over.append((pk, r["id"], to))
                if to == "notify":
                    self.event("warn", Msg("ev.rule_quota_notify", name=name, gb=gb))
                elif to in ("direct", "block"):
                    self.event("warn", Msg(f"ev.rule_quota_{to}", name=name, gb=gb))
                else:
                    u = Store.upstream(st, to[3:])
                    self.event("warn", Msg("ev.rule_quota", name=name, gb=gb, to=u["name"] if u else "?"))
            elif q * 0.9 <= used < q and r.get("quota_warned") != mk:
                p["quota_warned"] = mk
                self.event("warn", Msg("ev.rule_quota_warn", name=name, gb=gb))
            if r.get("quota_hit") and r["quota_hit"] != mk and used < q and "quota_hit" not in p:
                p["quota_hit"] = None
                if to != "notify":
                    self.event("info", Msg("ev.rule_quota_reset", name=name))
            if p:
                patches[(pk, r["id"])] = p
        if patches:
            def fn(s):
                rules = [(None, x) for x in s["routing"]["rules"]]
                for pk, cp in s["clients"].items():
                    rules += [(pk, x) for x in cp.get("rules") or []]
                for pk, x in rules:
                    p = patches.get((pk, x.get("id")))
                    if p:
                        x.update({k: v for k, v in p.items() if v is not None})
                        for k in [k for k, v in p.items() if v is None]:
                            x.pop(k, None)
            if over:
                self.limit_reached(st, rules=over)      # до записи отметок: диск полон — соединения всё равно закрыты
            self.store.mutate(fn)

    def _monthly_report(self, st: dict) -> None:
        """«Итоги месяца» в Telegram (1.24.0, галочка «Итоги месяца»): в первый проход нового месяца — трафик сервера,
        выходов и общих правил за прошлый. Один раз на месяц (traffic.reported); первый запуск после обновления только
        запоминает месяц — за неполный месяц итогов не шлём."""
        mk = month_key()
        y, m = map(int, mk.split("-"))
        prev = f"{y - 1}-12" if m == 1 else f"{y}-{m - 1:02d}"
        if self.traffic.reported in (prev, mk):
            return
        if self.traffic.reported is not None and self.notifier:
            from .. import notify, tgbot
            srv = (self.traffic.server.get("months") or {}).get(prev) or [0, 0]
            exits = [(u["name"], self.traffic.out_month(u["id"], prev)) for u in st["upstreams"]]
            exits.append((None, self.traffic.out_month("direct", prev)))
            rules = self.traffic.rules_month(prev)
            names = {r["id"]: r.get("comment") or ", ".join(r.get("lists") or [])
                     for r in st["routing"]["rules"] if r.get("id")}

            def build(lang: str) -> str:
                tx = notify.TEXTS.get(lang) or notify.TEXTS["en"]
                pair = lambda v: f"↓ {tgbot.fmt_size(v[1], lang)} ↑ {tgbot.fmt_size(v[0], lang)}"  # noqa: E731
                lines = [tx["monthly"].replace("{month}", notify.month_title(prev, lang)), f"{tx['monthly_total']}: {pair(srv)}"]
                rows = [(n or tx["monthly_direct"], v) for n, v in exits if sum(v)]
                if rows:
                    lines += ["", tx["monthly_exits"] + ":"] + [f"• {n} — {pair(v)}" for n, v in rows]
                top = sorted(((names[k], v) for k, v in rules.items() if k in names and sum(v)), key=lambda x: -sum(x[1]))
                # «По умолчанию» — своё у каждого протокола (этап 3.1); трафик был у одного — без его имени, как раньше
                dflt = [(p, v) for p in protos.PROTOS if sum(v := rules.get(traffic.general_default(p)) or [0, 0])]
                top = top[:6 - len(dflt)] + [(tx["monthly_default"] + (f" ({protos.TITLE[p]})" if len(dflt) > 1 else ""), v)
                                             for p, v in dflt]
                if top:
                    lines += ["", tx["monthly_rules"] + ":"] + [f"• {n} — {pair(v)}" for n, v in top]
                return "\n".join(lines)
            self.notifier.report("monthly", build)
        self.traffic.mark_reported(prev)

    def _exit_quotas(self, st: dict) -> None:
        """События квот выходов: 90 %, исчерпана, новый месяц. Отметки — в state, чтобы
        не повторять событие после перезапуска панели."""
        if self.acct_state != "ok":
            return
        mk = month_key()
        patches: dict[str, dict] = {}
        over: dict[str, str] = {}       # лимит кончился сейчас: выход → куда теперь (limit_reached)
        for u in st["upstreams"]:
            q = u.get("quota")
            if not q:
                continue
            used = self.traffic.out_used(u["id"])
            gb = float(f"{q / limits.GB:.3g}")
            to = self.quota_target(u)
            fb = to is not None
            p = {}
            if used >= q and u.get("quota_hit") != mk:
                p["quota_hit"] = p["quota_warned"] = mk
                if fb:
                    over[u["id"]] = to
                if to is None:
                    self.event("warn", Msg("ev.upstream_quota_notify", name=u["name"], gb=gb, uid=u["id"]))
                elif to in ("direct", "block"):
                    self.event("warn", Msg(f"ev.upstream_quota_{to}", name=u["name"], gb=gb, uid=u["id"]))
                else:
                    t = Store.upstream(st, to[3:])
                    self.event("warn", Msg("ev.upstream_quota", name=u["name"], gb=gb, uid=u["id"],
                                           to=t["name"] if t else "?"))
            elif q * 0.9 <= used < q and u.get("quota_warned") != mk:
                p["quota_warned"] = mk
                self.event("warn", Msg("ev.upstream_quota_warn", name=u["name"], gb=gb, uid=u["id"]))
            if u.get("quota_hit") and u["quota_hit"] != mk and used < q and "quota_hit" not in p:
                p["quota_hit"] = None
                if fb:
                    self.event("info", Msg("ev.upstream_quota_reset", name=u["name"], uid=u["id"]))
            if p:
                patches[u["id"]] = p
        if patches:
            def fn(s):
                for x in s["upstreams"]:
                    if x["id"] in patches:
                        x.update(patches[x["id"]])
            if over:
                self.limit_reached(st, exits=over)
            self.store.mutate(fn)
