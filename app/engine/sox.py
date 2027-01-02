"""Свои выходы SOCKS5 (этап 3.1, часть 3б): одна программа socksout.py на все такие выходы — её настройки и порты, запуск и
присмотр, счётчики, обрыв соединений при смене пути. Дорога к ней — nftgen.sox_chains и таблицы выходов (routes._sync_rules)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time

from .. import behind, config, ctflush, nftgen, routernet, shaping, socksinput, system
from ..i18n import Msg
from .common import APP_DIR, DNS_PORT, LOG_DIR, RUN_DIR, HelperRT, UpRT, _sha, _trim_log, clock, log

SOCKSOUT = os.path.join(APP_DIR, "socksout.py")
CTFLUSH = os.path.join(APP_DIR, "ctflush.py")
SOX_CONF = os.path.join(RUN_DIR, "socksout.json")
SOX_CTL = os.path.join(RUN_DIR, "socksout.sock")
SOX_HAND = os.path.join(RUN_DIR, "socksout-in.sock")  # сюда посредник правил по доменам отдаёт соединения клиентов
SOX_BEAT = os.path.join(RUN_DIR, "socksout-beat")   # пульс программы: время файла обновляется раз в секунду
SOX_HANG = 15            # с: пульс прежний дольше — программа зависла
SOX_PAUSE = 10           # с: между запусками — столько: проработавшая дольше поднимается сразу, в этом же проходе
# с: программы (или порта выхода) нет столько — выход не работает, клиенты — по его резерву; до того — отказ. Дольше SOX_HANG: зависшую
# панель успевает перезапустить раньше, чем уведёт клиентов на резерв (с «Напрямую» — мимо выхода)
SOX_GRACE = SOX_HANG + 10
SOX_BACKS = 3            # столько раз подряд срок SOX_GRACE начинается заново с её запуском: падает без конца — клиентам всё-таки резерв
SOX_START = 3.0          # с: столько проход ждёт, пока запущенная программа ответит
SOX_ASK = 2.0            # с: ответ программы на вопрос панели
SOX_PAIRS_MAX = 512      # портов «выход, ограничение правила»; больше — такое правило на выходе SOCKS5 без своего ограничения
PORT_BAD_SECS = 600      # с: порт занят другой программой — столько его не пробовать
CUT_PART = 2500          # пар «клиент, сайт» в одной просьбе оборвать: больше программа за раз не примет (Щ2.03)
PROBE = "awgr_probe"     # таблица nftables на миг проверки (sox_probe)
TCP_MEM = "/proc/sys/net/ipv4/tcp_mem"


def tcp_mem(path: str = TCP_MEM) -> list[int] | None:
    """Запас памяти TCP ядра, страниц: один на сервер, и файл есть только в сети хоста — там живёт панель, а программа выходов нет."""
    try:
        with open(path) as f:
            v = [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return None
    return v if len(v) == 3 and all(x > 0 for x in v) else None


def _no_cuts() -> dict:
    """Что осталось оборвать в программе: выходы целиком, пары «клиент, сайт»; who, udp — чьи записи потом проверить (_sox_stray)."""
    return {"exits": set(), "conns": set(), "who": set(), "udp": False}


def input_rule(t: system.Target, op: str) -> int:
    """Режим хоста: соединения, которые система отдаёт программе, для файрвола сервера (ufw) — входящие, и он их отбросил бы.
    Разрешить — только пакеты с меткой выхода и не к самому серверу: закрытые порты сервера клиентам не открываются. → сколько поставлено."""
    if getattr(t, "kind", None) != "host" or config.DRY_RUN:
        return 0
    names = [config.SOCKS_IFACE, config.WG_IFACE, *system.client_ifaces(t)] if op == "del" else system.client_ifaces(t)
    cmds = []
    for ifn in dict.fromkeys(names):
        rule = (f"INPUT -i {ifn} -m mark --mark {config.MARK_BASE:#x}/{nftgen.EXIT_MASK:#x} "
                "-m addrtype ! --dst-type LOCAL -j ACCEPT")
        cmds.append(f"{{ iptables -C {rule} 2>/dev/null || {{ iptables -I {rule} && echo AWGR_BACK; }}; }}" if op == "add" else
                    f"while iptables -C {rule} 2>/dev/null; do iptables -D {rule}; done")
    try:
        p = t.native(["sh", "-c", "command -v iptables >/dev/null 2>&1 || exit 0; " + "; ".join(cmds)], check=False, timeout=30)
        return str(getattr(p, "stdout", "") or "").count("AWGR_BACK")
    except Exception as e:  # noqa: BLE001
        log.info("input rule of SOCKS5 exits: %s", e)
        return 0


def own_input_drop(t: system.Target) -> None:
    """Откат ниже 1.27.0 в режиме хоста: разрешения DNS на сервере и посредника правил по доменам в INPUT (SniMixin._input_rule) на
    интерфейсах WireGuard и SOCKS5 — прочь: прежняя версия этих интерфейсов не знает, и строки оставались до перезагрузки (тестовый
    VPS, этап 3.1, часть 4). Строки awg0 — её же, она их и ведёт."""
    if config.DRY_RUN:
        return
    cmds = [f"while iptables -C {rule} 2>/dev/null; do iptables -D {rule} || break; done"
            for ifn in (config.WG_IFACE, config.SOCKS_IFACE)
            for proto, port in (("udp", DNS_PORT), ("tcp", DNS_PORT), ("tcp", int(config.SNI_PROXY_PORT)))
            for rule in [f"INPUT -i {ifn} -p {proto} --dport {port} -j ACCEPT"]]
    try:
        t.native(["sh", "-c", "command -v iptables >/dev/null 2>&1 || exit 0; " + "; ".join(cmds)], check=False, timeout=30)
    except Exception as e:  # noqa: BLE001
        log.info("input rules of WireGuard and SOCKS5: %s", e)


def leave_host(t: system.Target) -> None:
    """Откат ниже 1.27.0 в режиме хоста: то от дороги выходов SOCKS5, чего прежняя версия не знает и не уберёт до перезагрузки, —
    разрешение в INPUT (и DNS с посредником у WireGuard и SOCKS5 — own_input_drop), «к подсетям клиентов — основная таблица» и «всё — этот сервер» в таблицах выходов. Сами таблицы и их ip rule
    остаются, в них — только «некуда»: пока прежняя панель не поднимет свои туннели, пакет с меткой выхода не уйдёт никуда. Правила
    nftables стоят до прежней панели: программы нет, и клиентам таких выходов — отказ. Повторно — безвредно."""
    input_rule(t, "del")
    own_input_drop(t)
    p = t.ns(["ip", "-j", "rule", "show"], check=False)
    try:
        rules = json.loads(p.stdout or "[]")
        prios, near = [int(r.get("priority") or 0) for r in rules], [x for r in rules if (x := routernet.near_rule(r))]
    except (ValueError, TypeError, AttributeError):
        return
    lo, hi = config.RULE_PRIO_BASE + 1, config.RULE_PRIO_BASE + config.MAX_UPSTREAMS
    cmds = [f"rule del {x}" for x in near]
    cmds += [f"route del local default dev lo table {config.TABLE_BASE + x - config.RULE_PRIO_BASE}" for x in prios if lo <= x <= hi]
    if cmds:
        t.ns(["ip", "-force", "-batch", "-"], input="\n".join(cmds) + "\n", check=False)


class SoxMixin:
    """Выходы SOCKS5: программа socksout.py (часть Engine)."""
    sox: HelperRT | None = None
    sox_error: Msg | None = None              # почему программа не запустилась

    # ------------------------------------------------------------ что должно работать
    def sox_runs(self) -> dict[str, UpRT]:
        """Запущенные выходы SOCKS5: id → состояние."""
        return {uid: r for uid, r in self.rt.items() if getattr(r, "kind", "awg") == "socks5"}

    def _sox_exits(self, st: dict) -> dict[str, dict]:
        out, bps = {}, lambda v: int((shaping.mbit(v) or 0) * 125_000)
        runs = self.sox_runs()
        for u in st["upstreams"]:
            r = runs.get(u["id"])
            if r is None or not (r.socks_ip or config.DRY_RUN):
                continue
            s = self.parsed(u).socks
            out[u["id"]] = {"ip": r.socks_ip or s["host"], "port": s["port"], "user": s.get("user") or "",
                            "password": s.get("password") or "", "mark": r.mark, "burst": r.burst is True,
                            "up": bps(u.get("rate_up")), "down": bps(u.get("rate_down"))}
        return out

    def _sox_pairs(self, st: dict) -> set[tuple[str, int]]:
        """Пары «выход, номер ограничения правила» (ct label RULE_LIM_BASE + номер), которые сейчас встречаются в политиках: у
        каждой — свой порт программы, по нему она знает предел. У правила с балансировкой — все её выходы: открытое держится на
        своём и после переноса клиента."""
        ids = {u["num"]: u["id"] for u in st["upstreams"] if u["id"] in self.sox_runs()}
        lims = self.rule_limits(st)
        if not ids or not lims:
            return set()
        out = set()
        gp, cps = self._policies(st)
        for p in [gp, *cps.values()]:
            for (_, o), j in zip(p["rules"], p.get("lims") or ()):
                if j is not None and isinstance(o, int):
                    out.add((ids.get(int(o)), j))
            for (_, o), j in zip(p["domain"], p.get("dlims") or ()):       # QUIC по имени сайта — с меткой выхода; TCP — от посредника
                eff = self.resolve(o, st) if j is not None else None
                if isinstance(eff, int):
                    out.add((ids.get(int(eff)), j))
        own = [(pk, r) for pk, c in st["clients"].items() if c.get("rules_mode") == "custom" for r in c.get("rules") or []]
        for pk, r in [(None, r) for r in st["routing"]["rules"]] + own:
            lim = lims.get(self.rule_group(r, pk, pk is not None)) if r.get("balance") and r.get("id") else None
            if lim:
                out |= {(uid, lim[0]) for uid in r["balance"] if uid in ids.values()}
        return {x for x in out if x[0]}

    def _sox_shared(self, t: system.Target, st: dict, pairs: set) -> frozenset[int]:
        """Чьи пределы скорости надо делить с ядром (share.py): правило ведёт и в выход SOCKS5, и мимо него — через туннель или
        «Напрямую». Ведёт только в SOCKS5 — предел целиком у программы."""
        ours, mine = {j for _, j in pairs}, {u["num"] for u in st["upstreams"] if u["id"] in self.sox_runs()}
        if not ours or not self.share_allowed(t):
            return frozenset()
        out = set()
        gp, cps = self._policies(st)
        for p in [gp, *cps.values()]:
            for (_, o), j in [*zip(p["rules"], p.get("lims") or ()), *zip(p["domain"], p.get("dlims") or ())]:
                if j in ours and j not in out:
                    eff = self.resolve(o, st) if isinstance(o, str) else o
                    if eff != "block" and not (isinstance(eff, int) and int(eff) in mine):
                        out.add(j)
        lims, runs = self.rule_limits(st), self.sox_runs()
        own = [(pk, r) for pk, c in st["clients"].items() if c.get("rules_mode") == "custom" for r in c.get("rules") or []]
        for pk, r in [(None, r) for r in st["routing"]["rules"]] + own:
            lim = lims.get(self.rule_group(r, pk, pk is not None)) if r.get("balance") and r.get("id") else None
            if lim and lim[0] in ours and any(uid not in runs for uid in r["balance"]):
                out.add(lim[0])
        return frozenset(out)

    def _sox_assign(self, exits: dict, pairs: set) -> dict[tuple[str, int | None], int]:
        """Порты программы: {(выход, номер ограничения | None): порт}. Порт остаётся за своей парой, пока она есть. Ушедшая пара
        держит его ещё один проход (без предела): прежние правила nftables ведут туда до конца этого. Порт прошлого прохода другой
        паре не достаётся: по прежним правилам клиенты удалённого выхода попали бы в новый."""
        want = [(uid, None) for uid in exits] + sorted(x for x in pairs if x[0] in exits)[:SOX_PAIRS_MAX]
        last = self.__dict__.setdefault("_sox_ports", {})
        bad = self.__dict__.setdefault("_sox_bad", {})
        now = clock()
        for p in [p for p, till in bad.items() if till <= now]:
            del bad[p]
        ports = {k: last[k] for k in want if k in last and last[k] not in bad}
        busy = {*last.values(), *bad}
        free = (p for p in config.SOX_PORTS if p not in busy)
        for k in want:
            if k not in ports:
                p = next(free, None)
                if p is None:
                    break
                ports[k] = p
        self._sox_late = {p: k[0] for k, p in last.items() if k[0] in exits and p not in ports.values() and p not in bad}
        self._sox_ports = ports
        return ports

    def sox_ports(self, uid: str) -> dict:
        """Порты выхода для правил nftables (nftgen.sox_chains)."""
        ports = getattr(self, "_sox_ports", None) or {}
        return {"port": ports.get((uid, None)), "lims": {j: p for (u, j), p in ports.items() if u == uid and j is not None}}

    def _sox_conf(self, t: system.Target, st: dict, exits: dict) -> dict:
        pairs = self._sox_pairs(st)
        ports = self._sox_assign(exits, pairs)
        self._shared = self._sox_shared(t, st, pairs)
        if config.DRY_RUN:
            return {}
        rates = self.limit_rates(st) if pairs else {}
        lims = sorted({j for _, j in ports if j is not None})
        mem = tcp_mem()
        return {"version": 1, "beat": SOX_BEAT, "cc": "bbr", **({"tcp_mem": mem} if mem else {}), "exits": exits,
                "limits": {str(j): {"down": rates[j][0], "up": rates[j][1], **({"shared": True} if j in self._shared else {})} for j in lims},
                "nets": sorted(self.own_nets(t)),
                "listen": [{"port": p, "exit": uid, "lim": None if j is None else str(j)} for (uid, j), p in ports.items()]
                + [{"port": p, "exit": uid, "lim": None} for p, uid in self._sox_late.items()]}

    # ------------------------------------------------------------ программа
    def _sync_sox(self, t: system.Target, st: dict) -> None:
        """Держит программу запущенной, пока есть включённый выход SOCKS5, с настройками этого прохода. Зовётся до правил nftables:
        её порты открыты раньше, чем правила поведут туда пакеты."""
        exits = self._sox_exits(st)
        d = self.sox
        if not exits:
            if d:
                self._stop_sox()
                self._sox_input(t, "del")
            self._sox_retry, self._sox_ports, self._sox_late, self._shared = 0.0, {}, {}, frozenset()
            return
        if d and (d.key != t.key or d.proc.poll() is not None or self._sox_hung()):
            fell = d.key == t.key                # сеть сервера новая — программа не падала
            if fell:
                self._sox_died(st)
            self._stop_sox(fell)
            d = None
        for _ in range(4):                       # порт занят другой программой — с другим, сразу
            cfg = self._sox_conf(t, st, exits)
            if config.DRY_RUN:
                return
            h = _sha(json.dumps(cfg, sort_keys=True))
            if d is not None and d.cfg_hash == h:
                return
            fd = os.open(SOX_CONF + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # в нём пароли прокси
            with os.fdopen(fd, "w") as f:
                json.dump(cfg, f)
            os.replace(SOX_CONF + ".tmp", SOX_CONF)
            if d is None:
                d = self._start_sox(t, h)
                got = self.sox_ask({"op": "stats"}) if d else None
                self._sox_back(got)
                failed = {x["port"] for x in cfg["listen"]} - set(got["ports"]) if got else set()
            else:
                got = self.sox_ask({"op": "reload"})
                if not got or not got.get("ok"):
                    log.warning("SOCKS5 exits: the settings are not taken: %s", (got or {}).get("error") or "no answer")
                    return                       # прежние настройки работают; следующий проход — снова
                d.cfg_hash = h
                failed = {int(p) for p in got.get("failed") or ()}
            if not failed:
                return
            log.info("SOCKS5 exits: ports %s are taken, trying others", sorted(failed))
            self._sox_bad.update(dict.fromkeys(failed, clock() + PORT_BAD_SECS))

    def _start_sox(self, t: system.Target, h: str) -> HelperRT | None:
        wait = SOX_PAUSE - (clock() - self._sox_retry) if getattr(self, "_sox_retry", 0.0) else 0      # 0.0 — запустить сразу
        if wait > 0:
            return None
        self._sox_retry = clock()
        for p in (SOX_BEAT, SOX_CTL, SOX_HAND):
            try:
                os.unlink(p)
            except OSError:
                pass
        logp = os.path.join(LOG_DIR, "socksout.log")
        _trim_log(logp)
        with open(logp, "a") as logf:
            proc = subprocess.Popen(["nsenter", "-t", str(t.pid), "-n", "--", "python3", SOCKSOUT, "--conf", SOX_CONF, "--ctl", SOX_CTL,
                                     "--hand", SOX_HAND],
                                    stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
        d = HelperRT(proc, t.key, h)
        end = clock() + SOX_START
        while proc.poll() is None and clock() < end:
            if self.sox_ask({"op": "stats"}, quiet=True):
                break
            time.sleep(0.05)
        if proc.poll() is not None:
            try:
                with open(logp) as f:
                    tail = f.read()[-300:].strip()
            except OSError:
                tail = ""
            self.sox_error = Msg("sys.socks_start_failed", detail=tail or f"exit code {proc.returncode}")
            log.warning("SOCKS5 exits: not started: %s", tail)
            return None
        self.sox, self.sox_error = d, None
        self._sox_input(t, "add")
        return d

    def _stop_sox(self, fell: bool = False) -> None:
        """Остановить программу: открытые соединения она закрывает сбросом. Порты пар остаются за ними — до новых правил. fell — упала или
        зависла: следующий запуск — через SOX_PAUSE; остановили сами (новая сеть сервера, цель пропала) — сразу (Я4б.06)."""
        d, self.sox = self.sox, None
        if not fell:
            self._sox_retry = 0.0
        if d is None:
            return
        if d.proc.poll() is None:
            d.proc.terminate()
            try:
                d.proc.wait(5)
            except subprocess.TimeoutExpired:
                d.proc.kill()
        for p in (SOX_CONF, SOX_CTL, SOX_HAND):
            try:
                os.unlink(p)
            except OSError:
                pass

    def _sox_died(self, st: dict) -> None:
        """Упала или зависла: соединения всех выходов SOCKS5 оборваны. В журнал — не чаще раза в минуту: падает раз за разом — не
        поток строк."""
        now = clock()
        if now - getattr(self, "_sox_died_at", -60.0) >= 60:
            self._sox_died_at = now
            runs = self.sox_runs()
            for u in st["upstreams"]:
                if u["id"] in runs:
                    self.event("warn", Msg("ev.exit_down", name=u["name"]))

    def _sox_hung(self) -> bool:
        d = self.sox
        return bool(d) and d.hung(SOX_BEAT, SOX_HANG)

    def sox_ask(self, msg: dict, quiet: bool = False) -> dict | None:
        """Вопрос программе (сокет управления). None — не ответила."""
        try:
            return socksinput.control(SOX_CTL, msg, timeout=SOX_ASK)
        except (OSError, ValueError) as e:
            if not quiet:
                log.info("SOCKS5 exits: no answer to %s: %s", msg.get("op"), e)
            return None

    _lost_seen: tuple = (None, {})            # (запуск программы, что она говорила в прошлый раз)
    _lost: dict = {"outs": {}, "rules": {}}   # вычесть из трафика выходов — {(адрес клиента, интерфейс выхода): байт} — и правил:
                                              # {(адрес клиента, номер правила): байт}

    def _sox_lost(self, st: dict) -> None:
        """Сколько UDP от клиентов программа выбросила с прошлого раза (сверх предела скорости, прокси без UDP): ядро считает пакеты
        клиента на входе, ещё до неё, и в трафик и месячный лимит шло то, что никуда не ушло (Щ2.12)."""
        got = self.sox_ask({"op": "lost"}, quiet=True) if self.sox else None
        if not got or not isinstance(got.get("lost"), list):
            return
        num = {u["id"]: f"{config.IFACE_PREFIX}{u['num']}" for u in st["upstreams"]}
        now = {(ip, uid, slot): n for ip, uid, slot, n in got["lost"]}
        was = self._lost_seen[1] if self._lost_seen[0] == got["born"] else {}
        self._lost_seen = (got["born"], now)
        outs, rules = dict(self._lost["outs"]), dict(self._lost["rules"])
        for (ip, uid, slot), n in now.items():
            if (n := n - was.get((ip, uid, slot), 0)) > 0:
                for d, k in ((outs, (ip, num.get(uid))), (rules, (ip, slot))):
                    if k[1] is not None:
                        d[k] = d.get(k, 0) + n
        self._lost = {"outs": outs, "rules": rules}

    def _sox_input(self, t: system.Target, op: str) -> int:
        """Входящие соединения программы в файрволе хоста (input_rule)."""
        return input_rule(t, op)

    # ------------------------------------------------------------ ядро
    def sox_probe(self, t: system.Target) -> str:
        """Умеет ли ядро цели дорогу этих выходов: "reject" | "drop" (старое: отказа в prerouting нет) | ошибка nft. Один раз на цель.
        Правила ставятся на самом деле, отдельной таблицей, и сразу убираются: `nft -c` старое ядро (5.4) до конца не проверяет и
        «отказ» пропускает — а весь набор правил потом не встал бы. Метка — номера 0: такого выхода не бывает, трафика это не касается."""
        got = getattr(self, "_sox_kernel", None)
        if got is None or got[0] != t.key:
            path, err = os.path.join(RUN_DIR, "sox-probe.nft"), ""
            for way in ("reject", "drop"):
                with open(path, "w") as f:
                    f.write(f"table ip {PROBE} {{}}\ndelete table ip {PROBE}\ntable ip {PROBE} {{\n" + "\n".join(
                        nftgen.sox_chains("awg0", [{"num": 0, "sox": {"port": 1}}], way == "reject")) + "\n}\n")
                p = t.ns(["nft", "-f", path], check=False, timeout=30)
                if p.returncode == 0:
                    t.ns(["nft", "delete", "table", "ip", PROBE], check=False, timeout=30)
                    break
                err = err or (p.stderr or p.stdout or "").strip()[-200:] or "nft"
            else:
                way = err
            got = self._sox_kernel = (t.key, way)
        return got[1]

    # ------------------------------------------------------------ работает ли
    def sox_serves(self, uid: str, stats: dict | None) -> bool:
        """Программа держит этот выход: ответила, и его порт открыт."""
        port = self.sox_ports(uid)["port"]
        return bool(stats) and uid in (stats.get("exits") or {}) and port in (stats.get("ports") or ())

    def sox_alive(self, uid: str, r: UpRT, stats: dict | None) -> bool:
        """Нет программы меньше SOX_GRACE — выход ещё «работает»: панель поднимает её сразу, а на это время соединениям — отказ, а не
        резерв (с «Напрямую» — мимо выхода)."""
        if self.sox_serves(uid, stats):
            steady = self.sox is None or clock() - self.sox.started >= SOX_PAUSE
            if steady or r.sox_back < SOX_BACKS:
                r.sox_lost = None
            r.sox_back = 0 if steady else r.sox_back
            return True
        if r.sox_lost is None:
            r.sox_lost = clock()
        return clock() - r.sox_lost < SOX_GRACE

    def _sox_back(self, stats: dict | None) -> None:
        """Программа поднялась — SOX_GRACE снова с нуля: живой её застаёт только следующий проход, и упади она раньше него, срок шёл бы от
        первого падения — клиенты с резервом «Напрямую» ушли бы мимо выхода, хотя между падениями всё работало (Я4б.05). Не больше
        SOX_BACKS раз, пока она не проработает SOX_PAUSE, и только пока срок не вышел: ушедших на резерв возвращает проход, который видит её
        живой."""
        for uid, r in self.sox_runs().items():
            if r.sox_lost is not None and r.sox_back < SOX_BACKS and clock() - r.sox_lost < SOX_GRACE and self.sox_serves(uid, stats):
                r.sox_lost, r.sox_back = None, r.sox_back + 1

    def _sox_due(self) -> bool:
        """Присмотр раз в секунду: у какого-то выхода срок SOX_GRACE только что вышел — нужен проход."""
        due = {uid for uid, r in self.sox_runs().items() if (lost := getattr(r, "sox_lost", None)) is not None      # один раз: проход ставит None
               and clock() - lost >= SOX_GRACE and (self.health.get(uid) or {}).get("healthy")}
        return bool(due)

    # ------------------------------------------------------------ смена пути
    def _sox_left(self, st: dict) -> set[str]:
        """Выходы SOCKS5, через которые с этого прохода ничего нового не идёт (лёг, не работает его адрес, кончился лимит). Открытое
        через них само не переедет: живое соединение ядро отдаёт программе раньше, чем смотрит правила, и поток UDP остался бы на
        лежащем выходе навсегда."""
        runs = self.sox_runs()
        now = {u["id"] for u in st["upstreams"] if u["id"] in runs and self.resolve("up:" + u["id"], st) == u["num"]}
        was, self._sox_on = getattr(self, "_sox_on", set()), now
        return {uid for uid in was - now if uid in runs}

    def _cut_sox(self, t: system.Target, job: dict, exits) -> bool:
        """Оборвать в программе соединения, чей путь сменился: какие — решает то же правило, что у записей conntrack (ctflush.changed),
        exits — все через эти выходы. После новых правил и ctflush: приложение подключится заново уже новым путём. Программа не
        ответила (→ False) — следующий проход (_sox_todo, _sox_jobs). И вопрос, и просьба — частями: все соединения большого
        сервера в одну строку не помещаются, и не обрывалось бы ни одного (Щ2.03)."""
        todo = self.__dict__.setdefault("_sox_todo", _no_cuts())
        todo["exits"] |= set(exits)
        clients, lan = sorted({*job.get("clients", ()), *job.get("quic", ())}), behind.Behind(self.behind_rows())
        if self.sox is None or config.DRY_RUN:
            self._sox_todo = _no_cuts()
            return True
        n = 0
        if todo["exits"]:                       # выход целиком — раньше списка и независимо от него
            n = self._sox_cut_part(todo, {"exits": sorted(todo["exits"])})
            if n is None:
                self._sox_keep(job if clients else None)
                return False
            todo["who"] |= {c["ip"] for c in self.led if c.get("ip")}
            todo["exits"] = set()
        if clients:
            rows = self._sox_conns(clients)
            if rows is None:
                self._sox_keep(job)
                return False
            todo["conns"] |= {(e["src"], e["dst"]) for e in ctflush.changed({k: v for k, v in job.items() if k != "who"}, rows)}
        while todo["conns"]:
            part = sorted(todo["conns"])[:CUT_PART]
            k = self._sox_cut_part(todo, {"conns": list(map(list, part))})
            if k is None:
                return False
            n += k
            todo["who"] |= {lan.client(src) for src, _ in part}
            todo["conns"].difference_update(part)
        if n:
            log.info("SOCKS5 exits: connections with a new path: %s cut", n)
        self._sox_todo = _no_cuts()
        if todo["udp"] and todo["who"]:
            self._sox_stray(t, todo["who"])
        return True

    def _sox_keep(self, job: dict | None) -> None:
        """Программа не ответила: смены пути — следующему проходу."""
        if job:
            self._sox_jobs = [*getattr(self, "_sox_jobs", []), job][-8:]

    def _sox_conns(self, clients: list[str]) -> list[dict] | None:
        """Открытые соединения этих клиентов у программы — как записи conntrack, для ctflush.changed. None — не ответила. Отданных ей
        посредником здесь нет, поэтому адрес сайта у каждой — настоящий (rsrc)."""
        rows, after, whose = [], None, behind.Behind(self.behind_rows()).client
        while True:
            got = self.sox_ask({"op": "conns", "clients": clients, **({"after": after} if after else {}), **self.behind_job()})
            if got is None:
                return None
            rows += [{"src": c, "who": whose(c), "dst": s, "rsrc": s, "proto": proto, "dport": port,
                      "mark": ctflush.QUIC_CT_BIT if proto == socket.IPPROTO_UDP else 0} for c, s, _, proto, port in got["conns"]]
            if not got.get("more") or not got["conns"]:
                return rows
            after = got["conns"][-1]

    def _sox_cut_part(self, todo: dict, what: dict) -> int | None:
        """Одна просьба оборвать → сколько соединений TCP. todo["udp"] — закрыт хоть один живой поток UDP; просьба без ответа могла
        и сделаться, и тогда в следующий раз закрывать уже нечего — тоже «да»."""
        got = self.sox_ask({"op": "cut", "exits": [], "conns": [], **what})
        if got is None:
            todo["udp"] = True
            return None
        todo["udp"] = todo["udp"] or bool(got.get("udp"))
        return int(got.get("cut") or 0)

    def _sox_stray(self, t: system.Target, who) -> None:
        """Записи conntrack потоков UDP, которые программа только что закрыла (Щ1.05). Между удалением прежних (ctflush) и обрывом сокет
        потока ещё жив: пакет звонка в этот миг ядро отдаёт ему и заводит новую запись — без подмены адреса, и дальше звонок шёл бы
        новым путём с внутренним адресом клиента, молча, сколько бы ни продолжался. Теперь сокета нет — убрать их."""
        job = {"stray": sorted(who), "marks": [nftgen.mark_for(r.num) for r in self.sox_runs().values()], "skip": list(nftgen.LOCAL_NETS),
               **self.behind_job()}
        p = t.ns([sys.executable, CTFLUSH], input=json.dumps(job), check=False, timeout=60)
        log.info("SOCKS5 exits: UDP records left without NAT: %s", (p.stdout or p.stderr or "").strip()[:200])

    def _sox_drops(self, t: system.Target, st: dict) -> None:
        """Конец прохода, новые правила стоят: выходы, которые только что перестали работать, и то, что в прошлый раз не дошло. Записи
        conntrack этих выходов — тоже прочь (по метке, которую ставит c_socks): у них нет подмены адреса, и поток UDP ушёл бы
        «Напрямую» с внутренним адресом клиента."""
        left = self._sox_left(st)
        if left and not config.DRY_RUN:
            job = {"marks": [nftgen.mark_for(r.num) for uid, r in self.sox_runs().items() if uid in left],
                   "who": sorted(c["ip"] for c in self.led if c.get("ip")), **self.behind_job()}
            t.ns([sys.executable, CTFLUSH], input=json.dumps(job), check=False, timeout=60)
        jobs, self._sox_jobs = getattr(self, "_sox_jobs", []), []
        todo = getattr(self, "_sox_todo", None) or {}
        if not jobs and (left or any(todo.values())):
            jobs = [{}]
        for i, job in enumerate(jobs):
            if not self._cut_sox(t, job, left):
                self._sox_jobs += jobs[i + 1:]       # не отвечает: каждый вопрос держал бы проход SOX_ASK
                break
            left = ()
