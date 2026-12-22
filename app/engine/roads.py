"""Дорога выхода (этап 3.1, часть 5): чьей сетью и с какого порта туннель AmneziaWG или WireGuard подключается к своему серверу, смена
этого на ходу — без перезапуска туннеля, — и что с открытыми соединениями клиентов, когда выход упал или вернулся."""
from __future__ import annotations

import ipaddress
import json
import sys
import threading

from .. import awgconf, config, ctflush, nftgen, protos, srcaddr, system
from ..i18n import Msg
from .common import UpRT, _sha, clock, log
from .routes import CTFLUSH
from .tunnels import RERESOLVE_EVERY, tool_of

# с: выход не отвечает столько — новый порт отправителя, и дальше не чаще (#75, #76): режут не только адрес сервера, но и сам поток
# (адрес и порт отправителя) — и после снятия блокировки адреса прежний порт, с которого туннель стучится без перерыва, так и не проходил
PORT_EVERY = 180


class RoadsMixin:
    """Дорога выходов и соединения, у которых она сменилась (часть Engine)."""

    # ------------------------------------------------------------ чьей сетью
    def road_host(self, u: dict, spare: bool = False) -> tuple[str, str]:
        """(адрес или имя сервера выхода, порт): из конфига или запасной. Нет его, он тот же или конфиг не разбирается — пусто."""
        try:
            pc = self.parsed(u)
            if not pc.endpoint:                 # обратный выход (PR #71): дороги к серверу нет — сервер звонит сам
                return "", ""
            host, port = awgconf.split_endpoint(pc.endpoint)
            two = awgconf.spare_endpoint(u.get("spare") or "", port) if spare else ("", "")
        except awgconf.ConfigError:             # конфиг не разбирается: выход и так не запустится
            return "", ""
        return (host, port) if not spare else two if two != (host, port) else ("", "")

    def reverse(self, u: dict) -> bool:
        """Обратный выход (PR #71; этап 3.1, часть 6а): его сервер звонит сам — ни своей дороги, ни адреса подключения, ни нового
        порта отправителя у него нет (порт — тот, на который звонят)."""
        try:
            pc = self.parsed(u)
        except awgconf.ConfigError:
            return False
        return bool(pc.kind == "awg" and pc.listen_port and not pc.endpoint)

    def exit_inside(self, u: dict, spare: bool = False) -> bool:
        """Сервер выхода — в частной сети (#70: внутренняя сеть провайдера, сеть Docker этой машины): туннель идёт туда дорогой самой
        системы, без метки исходящего адреса, и от него не зависит — путь исходящего адреса ведёт только в интернет. Имя — по
        последнему разбору (_ep_ip: запуск выхода, _reresolve); ещё не разобрано — как раньше, с адреса."""
        host = self.road_host(u, spare)[0]
        return srcaddr.private(srcaddr.ipv4(host) or (getattr(self, "_ep_ip", None) or {}).get(host))

    def exit_addr(self, st: dict, u: dict) -> str:
        """С какого адреса выход подключается к своему серверу по основной дороге: во внутреннюю сеть — всегда с адреса системы."""
        return srcaddr.SYSTEM if self.exit_inside(u) else srcaddr.bind_of(st, u)

    def road_ok(self, st: dict, u: dict, spare: bool) -> bool:
        """С этой дороги выход может подключиться: с адреса системы и к серверу во внутренней сети — всегда, с исходящего адреса — если тот
        работает и его путь стоит (иначе туннель стучится в никуда: маршрут адреса — unreachable)."""
        b = srcaddr.bind_of(st, u)
        if b == srcaddr.SYSTEM or self.exit_inside(u, spare) or self.reverse(u):
            return True
        return isinstance(self.direct_out(srcaddr.PFX + b, st), nftgen.Addr)

    def road_mark(self, st: dict, u: dict, spare: bool) -> int:
        """Метка внешних пакетов туннеля выхода («Подключаться с адреса»): 0 — адрес системы (и к серверу во внутренней сети,
        exit_inside), иначе метка адреса."""
        b = srcaddr.bind_of(st, u)
        if b == srcaddr.SYSTEM or self.exit_inside(u, spare) or self.reverse(u):
            return 0
        k = self.addr_slot(b)
        if not k:                       # адресов больше, чем номеров: не бывает (srcaddr.OUT_HOSTS_MAX = ADDR_MAX)
            raise system.SysError(Msg("addr.no_slot", addr=b))
        return nftgen.addr_mark(k)

    def road_addr(self, u: dict, spare: bool) -> str:
        """«ip:порт» дороги; пусто — её нет или имя ещё не разобрано. Имя разбирается в фоне, не чаще раза в RERESOLVE_EVERY: ответ — к
        следующему взгляду, а пока — прежний."""
        host, port = self.road_host(u, spare)
        if not host:
            return ""
        ip = self.name_ip(host, wake=False)
        return awgconf.hostport(ip, port) if ip else ""

    def name_ip(self, host: str, wake: bool = True, ask: bool = True) -> str:
        """Адрес имени: IP — сам он; имя разбирается в фоне, не чаще раза в RERESOLVE_EVERY, ответ — к следующему взгляду, а пока —
        прежний ("" — ещё ни разу). Одно на дорогу выхода (запасной адрес, #70) и на клиента, которому сервер звонит сам (сторона B
        обратного выхода, этап 3.1, часть 6б). wake — адрес сменился: проход сразу (он и перепишет конфиг сервера), а не через минуту;
        ask=False — только то, что уже известно (опрос страницы разбор не начинает)."""
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        known, asked = self.__dict__.setdefault("_ep_ip", {}), self.__dict__.setdefault("_ep_asked", {})
        if ask and clock() - asked.get(host, -RERESOLVE_EVERY) >= RERESOLVE_EVERY:
            asked[host] = clock()

            def run():
                try:
                    ip = awgconf.resolve_host(host)
                except awgconf.ConfigError as e:
                    log.info("%s", e)
                    return
                was, known[host] = known.get(host), ip
                if wake and ip != was:
                    self.trigger()
            threading.Thread(target=run, name="road-name", daemon=True).start()
        return known.get(host) or ""

    @staticmethod
    def up_hash(pc: awgconf.UpstreamConf, mark: int) -> str:
        """Отпечаток запущенного выхода: сменился — туннель запускается заново. Метка внешних пакетов — с какого адреса подключаться."""
        return _sha((pc.setconf if pc.kind == "awg" else pc.raw) + str(pc.mtu) + (f"|{mark:#x}" if mark else ""))

    def _start_road(self, r: UpRT, pc: awgconf.UpstreamConf, host: str, ip: str) -> None:
        """Запуск выхода, имя его сервера только что разобрано: он во внутренней сети — сразу без метки адреса (иначе следующий проход
        запустил бы туннель заново)."""
        self.__dict__.setdefault("_ep_ip", {})[host] = ip
        if r.mark and srcaddr.private(ip):
            r.mark, r.conf_hash = 0, self.up_hash(pc, 0)

    def _move_road(self, t: system.Target, r: UpRT, pc: awgconf.UpstreamConf, addr: str, mark: int) -> None:
        """Другой адрес сервера у работающего туннеля, без перезапуска: соединения клиентов живут, пока живы обе дороги. Метка — с
        какого адреса подключаться — вместе с ним: во внутреннюю сеть она увела бы в интернет. Отпечаток (conf_hash) — дело того, кто
        зовёт: он по основной дороге, и запасная его не меняет."""
        road = [] if mark == r.mark else ["fwmark", f"{mark:#x}"]
        t.ns([tool_of(r), "set", r.iface, *road, "peer", pc.peer_public_key, "endpoint", addr], timeout=10)
        r.mark = mark

    # ------------------------------------------------------------ новый порт отправителя
    def _fresh_port(self, t: system.Target, u: dict, r: UpRT, alive: bool, fell: bool) -> None:
        """Выход не отвечает — подключаться с нового порта (PORT_EVERY). Туннель не перезапускается: перезапущенный полминуты
        «подключается», и клиенты, которые уже идут по резерву, сидели бы это время без связи. fell — работал и перестал: он и так
        молчал дольше PORT_EVERY (возраст рукопожатия) — новый порт сразу. Событие — одно на простой."""
        if alive or getattr(r, "rev", False):    # у обратного выхода порт — тот, на который звонит его сервер
            r.silent = None
            return
        now = clock()
        if r.silent is None:
            r.silent, r.port_said = now - (PORT_EVERY if fell else 0), False
        if now - r.silent < PORT_EVERY:
            return
        r.silent = now
        try:
            t.ns([tool_of(r), "set", r.iface, "listen-port", "0"], timeout=15)       # 0 — свободный порт выбирает ядро
        except Exception as e:  # noqa: BLE001 — завис amneziawg-go: через PORT_EVERY снова
            log.info("%s: a new port: %s", r.iface, e)
            return
        if not r.port_said:
            r.port_said = True
            self.event("info", Msg("ev.exit_port", name=u["name"]))

    # ------------------------------------------------------------ выход упал или вернулся: открытые соединения
    def _roads_now(self, st: dict) -> tuple[dict[tuple[str, str], str], dict[int, str]]:
        """({(выход, протокол): дорога сейчас}, {метка: адрес туннеля} выходов, на которых соединениям есть чего ждать: работают или
        подключаются). Дороги — как их понимает ctflush.strayed; по протоколам — резерв «Напрямую» у каждого со своего адреса."""
        nat = {}
        for u in st["upstreams"]:
            try:
                pc = self.parsed(u)
                nat[u["num"]] = pc.address if pc.kind == "awg" else ""
            except awgconf.ConfigError:
                continue
        wait = self.pending_exits(st, {u["id"] for u in st["upstreams"]})
        ways, live = {}, {}
        for u in st["upstreams"]:
            for p in protos.PROTOS:
                to = self.resolve("up:" + u["id"], st, proto=p)
                if isinstance(to, int):
                    ways[u["id"], p] = ctflush.VIA + nat.get(to, "")
                else:
                    ways[u["id"], p] = ctflush.KEEP if to == "block" else str(to)       # «Напрямую»: direct или direct@адрес
                if u["num"] in nat and (to == u["num"] or u["id"] in wait):
                    live[nftgen.mark_for(u["num"])] = nat[u["num"]]
        return ways, live

    def _client_roads(self, st: dict, c: dict, ways: dict) -> dict:
        """Путь клиента для ctflush: {"rules": [[списки, дорога]] — по адресам, "default": дорога}."""
        pol = self.policy_for(st, c["public_key"])
        dl = self.domain_lists(st)

        def way(out: str, held: bool) -> str:
            if not out.startswith("up:"):
                return ctflush.KEEP if out == "block" else ctflush.DIRECT
            w = ways.get((out[3:], pol["proto"]), ctflush.KEEP)
            return "bal" + w if held and w.startswith(ctflush.VIA) else w
        rules = [[list(r["lists"]), way(*self.rule_out(st, r, c["public_key"], pol["own"]))] for r in pol["rules"]
                 if not any(lid in dl for lid in r["lists"])]
        out = self.default_out(st, c["public_key"], pol)
        return {"rules": rules, "default": way(out, pol["balanced"])}

    def _road_drops(self, t: system.Target, st: dict) -> None:
        """Конец прохода, новые правила стоят: выход упал и его клиентов ведёт резерв, или он вернулся — открытые соединения, чья
        подмена адреса от прежней дороги, закрыть (владелец 2026-12-21: сразу оборвать, приложение подключится заново). Резерв —
        «Блокировать»: вести некуда, соединения ждут возвращения. Что закрывать, решает сама запись (ctflush.strayed); здесь —
        только «что-то сменилось»: дорога выхода или его туннель (другой адрес в конфиге). Первый раз после запуска панели — тоже:
        выход мог упасть, пока её не было."""
        if config.DRY_RUN or not getattr(self, "clients", None):
            return
        cur, live = self._roads_now(st)
        was, had = getattr(self, "_road_was", None) or ({}, {})
        ways = {k: was.get(k) if w == ctflush.KEEP else w for k, w in cur.items()}       # закрыто сейчас — дорога не сменилась
        ways = {k: w for k, w in ways.items() if w is not None}
        moved = {k for k, w in ways.items() if was.get(k) != w}
        left = {m for m, a in had.items() if live.get(m) != a}
        if not moved and not left:
            self._road_was = ways, live         # вернулся той же дорогой — запомнить и это: упадёт снова, его соединения закрыть
            return
        pols, who, seen = [], {}, {}
        for c in self.clients:
            if c.get("ip"):
                p = self._client_roads(st, c, cur)
                who[c["ip"]] = seen.setdefault(json.dumps(p), len(pols))
                if who[c["ip"]] == len(pols):
                    pols.append(p)
        lids = sorted({lid for p in pols for x, _ in p["rules"] for lid in x})
        users = [c for c in self.clients if c.get("proto") == "socks" and c.get("ip")]
        job = {"ways": {"pols": pols, "who": who, "live": live, "marks": [nftgen.mark_for(u["num"]) for u in st["upstreams"]] + sorted(left),
                        "tunnels": sorted({a for _, a in self._tunnel_ips(st)} | {a for a in had.values() if a}),
                        "tell": [c["ip"] for c in users]},
               "lists": {lid: self._cidrs(lid) for lid in lids}, "skip": list(nftgen.LOCAL_NETS)}
        p = t.ns([sys.executable, CTFLUSH], input=json.dumps(job), check=False, timeout=60)
        try:
            got = json.loads(p.stdout or "")
        except ValueError:                      # не вышло — следующий проход снова: что сменилось, ещё не записано
            log.warning("connections of exits with a new way: %s", (p.stderr or p.stdout or "").strip()[-200:])
            return
        self._road_was = ways, live
        log.info("connections of exits with a new way: %s", {k: got.get(k) for k in ("seen", "deleted")})
        if users and was:
            paths = {c["ip"]: {"old": self._client_roads(st, c, {**ways, **was}), "new": self._client_roads(st, c, ways)} for c in users}
            for x in paths.values():            # балансировка перенесла — не смена дороги: что шло через упавший выход, сказал ctflush
                for y in (x["old"], x["new"]):
                    y["rules"] = [[a, "bal" if b.startswith(ctflush.BALANCED) else b] for a, b in y["rules"]]
                    y["default"] = "bal" if y["default"].startswith(ctflush.BALANCED) else y["default"]
            self._cut_socks(t, {"clients": paths, "lists": job["lists"], "skip": job["skip"]}, got.get("gone") or ())
        self._handler_drops(st, left, {uid for uid, _ in moved})

    def _handler_drops(self, st: dict, left: set[int], moved: set[str]) -> None:
        """Соединения посредника правил по доменам держат свой выход сами (nftgen, c_pin) и через упавший молчали бы: закрыть. Резерв
        «Блокировать» — ждут его, как и остальные, кроме балансировки: новые там идут через другие выходы. Программа выходов SOCKS5 свои
        закрывает сама (_sox_drops)."""
        bal = {i for p, _ in protos.routes(st) for i in self.balance_ids(st, p)}
        for rules in (st["routing"].get("rules") or [], *(c.get("rules") or [] for c in (st.get("clients") or {}).values())):
            bal.update(i for r in rules for i in r.get("balance") or ())
        ups = [u["id"] for u in st["upstreams"] if nftgen.mark_for(u["num"]) in left and (u["id"] in moved or u["id"] in bal)
               and u["id"] not in self.sox_runs()]
        if ups:
            self._queue_drops(("_drops_sni",), {}, ups)
