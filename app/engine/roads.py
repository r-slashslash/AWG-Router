"""Дорога выхода (этап 3.1, часть 5): чьей сетью и с какого порта туннель AmneziaWG или WireGuard подключается к своему серверу, смена
этого на ходу — без перезапуска туннеля, — и что с открытыми соединениями клиентов, когда выход упал или вернулся."""
from __future__ import annotations

import json
import sys

from .. import awgconf, config, ctflush, nftgen, protos, srcaddr, system
from ..i18n import Msg
from .common import UpRT, _sha, clock, log
from .routes import CTFLUSH
from .tunnels import tool_of

# с: выход не отвечает столько — новый порт отправителя, и дальше не чаще (#75, #76): режут не только адрес сервера, но и сам поток
# (адрес и порт отправителя) — и после снятия блокировки адреса прежний порт, с которого туннель стучится без перерыва, так и не проходил
PORT_EVERY = 180


class RoadsMixin:
    """Дорога выходов и соединения, у которых она сменилась (часть Engine)."""

    # ------------------------------------------------------------ чьей сетью
    def exit_inside(self, u: dict) -> bool:
        """Сервер выхода — в частной сети (#70: внутренняя сеть провайдера, сеть Docker этой машины): туннель идёт туда дорогой самой
        системы, без метки исходящего адреса, и от него не зависит — путь исходящего адреса ведёт только в интернет. Имя — по
        последнему разбору (_ep_ip: запуск выхода, _reresolve); ещё не разобрано — как раньше, с адреса."""
        try:
            host = awgconf.split_endpoint(self.parsed(u).endpoint)[0]
        except awgconf.ConfigError:             # конфиг не разбирается: выход и так не запустится
            return False
        return srcaddr.private(srcaddr.ipv4(host) or (getattr(self, "_ep_ip", None) or {}).get(host))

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
        какого адреса подключаться — вместе с ним: во внутреннюю сеть она увела бы в интернет."""
        road = [] if mark == r.mark else ["fwmark", f"{mark:#x}"]
        t.ns([tool_of(r), "set", r.iface, *road, "peer", pc.peer_public_key, "endpoint", addr], timeout=15)
        r.mark, r.conf_hash = mark, self.up_hash(pc, mark)

    # ------------------------------------------------------------ новый порт отправителя
    def _fresh_port(self, t: system.Target, u: dict, r: UpRT, alive: bool, fell: bool) -> None:
        """Выход не отвечает — подключаться с нового порта (PORT_EVERY). Туннель не перезапускается: перезапущенный полминуты
        «подключается», и клиенты, которые уже идут по резерву, сидели бы это время без связи. fell — работал и перестал: он и так
        молчал дольше PORT_EVERY (возраст рукопожатия) — новый порт сразу. Событие — одно на простой."""
        if alive:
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
            gen = getattr(self, "_drop_gen", 0) + 1
            self.__dict__.setdefault("_drops_sni", {}).update({f"up:{uid}": {} for uid in ups})
            self.__dict__.setdefault("_drop_at", {}).update({f"up:{uid}": gen for uid in ups})
            self._drop_gen = gen
            self.trigger()
