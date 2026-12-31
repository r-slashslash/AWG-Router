"""Обработчик правил по доменам (sniproxy.py): его настройки, запуск, присмотр раз в секунду, разбор QUIC по
имени сайта (метки выходов), счётчики трафика по сайтам."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import signal
import subprocess
import time

from .. import config, domains, lists, nftgen, system
from ..i18n import Msg
from . import sox
from .common import APP_DIR, LOG_DIR, RUN_DIR, HelperRT, _sha, _trim_log, clock, log

SNIPROXY = os.path.join(APP_DIR, "sniproxy.py")
SNI_CONF = os.path.join(RUN_DIR, "sni.json")
SNI_STATS = os.path.join(RUN_DIR, "sni-stats.json")
SNI_BEAT = os.path.join(RUN_DIR, "sni-beat")      # пульс sniproxy.py: mtime обновляется раз в секунду
SNI_WATCH_EVERY = 1                               # как часто панель смотрит на sniproxy.py, с
SNI_HANG = 15                                     # пульса нет дольше — цикл событий стоит
# с: проработал столько — не «не запускается», а упал: поднять сразу; пауза SNI_PAUSE — только упавшему раньше (как у программы DNS). До
# этапа 3.1, части 3г пауза считалась от запуска всегда, и упавший в первую минуту оставлял сайты из правил без правил до минуты
SNI_LIVED, SNI_PAUSE = 10, 60


class SniMixin:
    """Правила по доменам: sniproxy.py и QUIC по имени (часть Engine)."""

    def _watch_sni(self) -> None:
        """Присмотр за sniproxy.py и dnsproxy.py раз в секунду (а не раз в RECONCILE_INTERVAL): процесс завершился
        или его цикл событий стоит дольше SNI_HANG (DNS_HANG; не обновляет файл пульса) — сразу новый проход,
        который его перезапустит. Пока посредника нет, перенаправленные к нему соединения клиентов
        с правилами по доменам получают отказ; пока нет программы DNS (одна на все протоколы) — имён нет ни у кого (Ч1а.02:
        за ней до решений Ч не смотрел никто — до 10 с, зависшая — две минуты)."""
        while not self.stop_ev.wait(SNI_WATCH_EVERY):
            if config.DRY_RUN:
                continue
            try:
                self._look_helpers()
            except Exception:  # noqa: BLE001 — читает живое без замка: проход мог сменить его под рукой. Без перехвата поток кончался
                log.exception("watch of the helper programs")       # навсегда, и упавшая программа ждала прохода до 10 с (Я13а.03)

    def _look_helpers(self) -> None:
        """Один взгляд _watch_sni: упала, зависла или пора увести клиентов на резерв — разбудить проход."""
        for name, d, hung in (("sniproxy", self.sni, self._sni_hung),
                              ("dnsproxy", getattr(self, "dns", None), getattr(self, "_dns_hung", None)),
                              ("socksout", self.sox, self._sox_hung)):
            if not d or d.proc.poll() is None and not hung():
                continue
            if d.proc.poll() is None:
                log.warning("%s: no heartbeat, killing", name)
                d.proc.kill()
            self.wake.set()
        if self._sox_due():
            self.wake.set()

    def sni_stats(self) -> dict:
        """Счётчики sniproxy.py текущего процесса ({} — нет или чужие)."""
        if not self.sni:
            return {}
        try:
            with open(SNI_STATS) as f:
                s = json.load(f)
        except (OSError, ValueError):
            return {}
        return s if s.get("pid") == self.sni.proc.pid else {}

    def _quic_mark(self, st: dict, out: str) -> int:
        """Метка вердикта для первого пакета QUIC к сайту из правила: выход AWG — его туннель;
        «напрямую» — метка без ip rule (основная таблица); SOCKS5 — его туннель, только если у выхода
        включён QUIC (иначе отказ: браузер сразу переходит на TCP, где прокси получит имя сайта; UDP
        через прокси часто не работает и шёл бы к адресу из DNS клиента); «блок» — отказ.
        Неработающий выход — его резерв, как у TCP."""
        eff = self.resolve(out, st)
        if isinstance(eff, nftgen.Addr):
            return nftgen.addr_mark(eff.k)      # «Напрямую — адрес»: его метка, как у туннеля выхода
        if eff == "direct":
            return config.QUIC_DIRECT_MARK
        if isinstance(eff, int):
            u = next((x for x in st["upstreams"] if x.get("num") == int(eff)), None)
            try:
                if u and (self.parsed(u).kind != "socks5" or u.get("quic")):
                    return nftgen.mark_for(int(eff))
            except Exception:  # noqa: BLE001
                pass
        return config.MARK_BLOCK

    # ---------------------------------------------- правила по доменам (sniproxy.py)
    @staticmethod
    def client_subnets(t: system.Target, la: tuple[str, str] | None) -> list[str]:
        """Подсети клиентов, которым отвечают посредник правил по доменам и DNS на сервере: подсеть сервера (la —
        tunnel_addr) и в режиме контейнера — подсети всех входов (WireGuard — этап 2.2)."""
        out = [la[1]] if la else []
        if getattr(t, "kind", None) == "router":
            out += [n for n, _ in system.input_nets(t) if n not in out]
        elif getattr(t, "kind", None) == "host":
            # режим хоста: и клиенты сервера WireGuard на хосте (этап 2.2, часть 3), и пользователи входа SOCKS5 (этап 2.4,
            # часть 3в2) — пока они включены
            for n in (getattr(t, "wg_net", None), getattr(t, "socks_net", None)):
                if isinstance(n, str) and n and n not in out:
                    out.append(n)
        return out

    @staticmethod
    def _iface_addr(t: system.Target, ifn: str) -> tuple[str, str] | None:
        """Адрес IPv4 интерфейса и его подсеть — с живого интерфейса (нет интерфейса или адреса — None)."""
        p = t.ns(["ip", "-j", "-4", "addr", "show", "dev", ifn], check=False)
        try:
            for x in json.loads(p.stdout or "[]"):
                for a in x.get("addr_info") or []:
                    if a.get("family") == "inet" and a.get("local"):
                        net = ipaddress.ip_interface(f'{a["local"]}/{a.get("prefixlen", 24)}').network
                        return a["local"], str(net)
        except (ValueError, TypeError):
            pass
        return None

    @staticmethod
    def _conf_addr(srv) -> tuple[str, str] | None:
        """Адрес сервера в туннеле и подсеть его клиентов — из Address его конфига на диске (сервер ещё не поднят или
        перезапускается: интерфейса нет, а адрес у него будет этот)."""
        from .. import awgserver, users
        if srv is None:
            return None
        try:
            sc = awgserver.parse(srv.read_file(srv.conf_path) or "")
            addr, net = users.panel_dns_addr(sc), sc.network
            return (addr, str(net.network)) if addr and net else None
        except Exception:  # noqa: BLE001
            return None

    def tunnel_addr(self, t: system.Target) -> tuple[str, str] | None:
        """Адрес сервера в туннеле (на нём слушает sniproxy.py) и подсеть клиентов. Режим хоста — сервер AmneziaWG (awg0),
        выключенный — нет (адреса всех включённых серверов — listen_addrs, этап 2.3, часть 1в)."""
        if config.DRY_RUN:
            return "10.8.1.1", "10.8.1.0/24"
        if getattr(t, "kind", None) == "router":
            # режим контейнера (1.27.0): посредник и DNS на сервере слушают адрес маршрутизатора в сети связи; подсеть
            # клиентов — из конфига сервера (входа). Сервер без подсети — негде слушать (как «у интерфейса нет адреса»)
            net = t.client_net()
            if not net and system.awg_absent(t):
                net = next((n for n, _ in system.input_nets(t)), None)      # AmneziaWG нет — клиенты других входов (Ч2а2.01)
            return (t.link["router"], net) if net else None
        if system.awg_is_off(t):
            return None
        return self._iface_addr(t, t.iface)

    def listen_addrs(self, t: system.Target) -> list[tuple[str, str, str]]:
        """Где слушают DNS на сервере и посредник правил по доменам: [(протокол, адрес, подсеть его клиентов)].
        Режим хоста (этап 2.3, часть 1в; владелец 2026-12-07: «оба протокола не зависимы друг от друга должны быть») — у
        каждого включённого сервера свой адрес: AmneziaWG — awg0, WireGuard — awgw0; адрес — с живого интерфейса, нет его
        (служба ещё не запущена или перезапускается) — из конфига сервера на диске: программы слушают его заранее
        (IP_FREEBIND), и первый запрос клиента после запуска службы уже находит их. Выключенного протокола и закрытого
        интерфейса (запущен руками) нет в списке: его клиентам — ничего. Выключатель одного протокола адрес другого не
        трогает: обе программы (посредник и DNS — по одной на все протоколы) лишь перестают слушать его адрес. Режим
        контейнера — один адрес маршрутизатора в связи для всех входов."""
        if config.DRY_RUN or getattr(t, "kind", None) != "host":
            la = self.tunnel_addr(t)
            return [("awg", *la)] if la else []
        out = []
        opened = [x for x in system.client_ifaces(t) if x not in system.closed_ifaces(t)]
        for proto, ifn in (("awg", t.iface), ("wg", config.WG_IFACE), ("socks", config.SOCKS_IFACE)):
            if ifn not in opened:
                continue
            if proto == "awg":
                la = self.tunnel_addr(t) or self._conf_addr(system.server_of(t))
            elif proto == "wg":
                la = self._iface_addr(t, ifn) or self._conf_addr(getattr(t, "wg_files", None))
            else:
                # вход SOCKS5 (этап 2.4, часть 3в2): адрес хоста в его кабеле (кабеля ещё нет — тот же адрес заранее,
                # IP_FREEBIND), отвечать — его пользователям
                lay = getattr(t, "socks_lay", None) or {}
                la = (lay["router"], t.socks_net) if lay.get("router") and getattr(t, "socks_net", None) else None
            if la and all(la[0] != a for _, a, _ in out):
                out.append((proto, *la))
        return out

    def iface_of(self, t: system.Target, proto: str) -> str:
        """Интерфейс клиентов протокола в правилах этой цели: режим хоста — его сервер (awg0, awgw0), иначе — общий (связь
        маршрутизатора, интерфейс демо)."""
        if getattr(t, "kind", None) == "host" and proto == "wg":
            return config.WG_IFACE
        if getattr(t, "kind", None) == "host" and proto == "socks":
            return config.SOCKS_IFACE           # вход SOCKS5 на хосте — конец его кабеля (этап 2.4, часть 3в2)
        return t.iface

    def _sni_target(self, st: dict, out: str) -> dict:
        """Куда sniproxy.py ведёт соединение с совпавшим доменом: выход SOCKS5 — отдаёт программе выходов
        с именем сайта (engine/sox.py); выход AWG и «напрямую» — к исходному адресу с меткой выхода (адрес
        клиент получил из своего DNS); «блок» — соединение закрывается. Неработающий выход — его резерв."""
        eff = self.resolve(out, st)
        if eff == "block":
            return {"block": True}
        if isinstance(eff, nftgen.Addr):
            return {"mark": nftgen.addr_mark(eff.k), "acct": "direct"}      # трафик — в «Напрямую»
        if eff == "direct":
            return {"mark": 0, "acct": "direct"}
        u = next((x for x in st["upstreams"] if x["num"] == eff), None)
        try:
            socks = bool(u) and self.parsed(u).kind == "socks5"
        except Exception:  # noqa: BLE001
            socks = False
        acct = u["id"] if u else None           # для учёта трафика выхода (sniproxy считает байты)
        if socks:
            return {"exit": acct, "acct": acct}     # прокси, логин и исходящий адрес знает программа выходов
        return {"mark": nftgen.mark_for(eff), "acct": acct}

    @staticmethod
    def _acct_label(st: dict, out) -> str | None:
        """Выход после резолва → ключ учёта трафика: "direct" | id выхода | None (блок). «Напрямую — адрес» — тоже
        «Напрямую»: в «За месяц по выходам» отдельной строки у адреса нет (решение владельца 2026-11-26)."""
        if out == "direct" or isinstance(out, nftgen.Addr):
            return "direct"
        if out == "block":
            return None
        u = next((x for x in st["upstreams"] if x["num"] == out), None)
        return u["id"] if u else None

    def _sni_account(self) -> None:
        """Байты соединений sniproxy.py (по «клиент|выход») → трафик выходов. Через посредника
        идут TCP 80/443 клиентов с правилами по доменам: для сервера это входящие и исходящие
        соединения, а не транзит, поэтому таблица учёта nftables (hook forward) их не видит."""
        try:
            with open(SNI_STATS) as f:
                s = json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(s, dict) or not isinstance(s.get("pid"), int) or not isinstance(s.get("bytes"), dict):
            return
        st = self.store.snapshot()
        valid = {"direct"} | {u["id"] for u in st["upstreams"]}
        pk_of = {c["ip"]: c["public_key"] for c in self.led if c.get("ip")}
        self.traffic.update_sni(s["pid"], s["bytes"], valid, pk_of,
                                rule_of=self.rule_keys(st) if self.labels_on() else None, own=self._own_traffic())

    def _stop_sni(self) -> None:
        d, self.sni = self.sni, None
        if d and d.proc.poll() is None:
            d.proc.terminate()
            try:
                d.proc.wait(5)
            except subprocess.TimeoutExpired:
                d.proc.kill()
        if d and not config.DRY_RUN:
            try:
                self._sni_account()          # последние байты (процесс пишет их при остановке)
            except Exception:  # noqa: BLE001
                log.exception("sni traffic")

    def _input_rule(self, t: system.Target, op: str, ports=None) -> int:
        """Перенаправленные соединения клиентов и запросы к DNS панели — входящие для сервера
        (а не транзитные). Файрвол на iptables (ufw и т. п.) их бы отбросил: разрешаем порт на
        интерфейсе клиентов. op: "add" | "del"; ports — [(протокол, порт)], по умолчанию порт
        sniproxy.py. Нет iptables — ничего не делаем. Интерфейсы клиентов — все (режим хоста: и сервер WireGuard, этап 2.2,
        часть 3); снимается — и с интерфейса WireGuard, даже когда его уже нет в правилах (выключили). → сколько поставлено."""
        names = system.client_ifaces(t) + (system.closed_ifaces(t) if op == "del" else [])
        if op == "del" and getattr(t, "kind", None) == "host" and config.SOCKS_IFACE not in names:
            names.append(config.SOCKS_IFACE)    # и кабель входа SOCKS5, уже выключенного (этап 2.4, часть 3в2)
        cmds = []
        for proto, port in ports or [("tcp", int(config.SNI_PROXY_PORT))]:
            for ifn in names:
                rule = f"INPUT -i {ifn} -p {proto} --dport {int(port)} -j ACCEPT"
                if op == "add":
                    cmds.append(f"{{ iptables -C {rule} 2>/dev/null || {{ iptables -I {rule} && echo AWGR_BACK; }}; }}")
                else:
                    cmds.append(f"while iptables -C {rule} 2>/dev/null; do iptables -D {rule}; done")
        try:
            p = t.native(["sh", "-c", "command -v iptables >/dev/null 2>&1 || exit 0; " + "; ".join(cmds)],
                         check=False, timeout=30)
            return str(getattr(p, "stdout", "") or "").count("AWGR_BACK")
        except Exception as e:  # noqa: BLE001
            log.info("input rule: %s", e)
            return 0

    def _input_rules_follow(self, t: system.Target, again: bool = False) -> int:
        """Набор интерфейсов клиентов сменился (режим хоста: сервер WireGuard включили или выключили, этап 2.2, часть 3) —
        входящие к работающим посреднику и DNS на сервере разрешить и с нового: правило ставится при их запуске, а они
        уже работают. again — раз в минуту и без смены: их мог стереть чужой сброс (_host_nat_watch, Я1б.13). → сколько поставлено."""
        ifs = tuple(system.client_ifaces(t))
        if ifs == getattr(self, "_input_ifs", None) and not again:
            return 0
        n = 0
        if self.sni is not None:
            n += self._input_rule(t, "add") or 0
        if getattr(self, "dns", None) is not None:
            n += self._input_rule(t, "add", [("udp", 53), ("tcp", 53)]) or 0
        if self.sox is not None:
            n += self._sox_input(t, "add") or 0
        self._input_ifs = ifs
        return n

    def _sni_hung(self) -> bool:
        """Посредник жив, но его цикл событий стоит (HelperRT.hung)."""
        d = self.sni
        return bool(d) and d.hung(SNI_BEAT, SNI_HANG)

    def _sni_drops(self) -> list[dict]:
        """Смены пути для посредника (note_change; 1.25.0): он закрывает свои открытые соединения, чей путь стал другим
        (sniproxy.Sniffer.drop). → [{"gen", "clients", "exits"}, …] по порядку, номер растёт — сделанные он пропускает. Прежние
        остаются в настройках, пока он не написал в счётчиках, что до них дошёл: два прохода подряд переписали бы файл раньше,
        чем он его прочитал, и первая смена пропала бы (Ш3.02). Убираются — только вместе с новой: лишний SIGHUP ни к чему."""
        sent = self.__dict__.setdefault("_sni_sent", [])
        ready = self.drops_ready(self.__dict__.setdefault("_drops_sni", {}))
        if ready:
            done = self.sni_stats().get("drop")
            sent = [d for d in sent if self.sni and not (isinstance(done, int) and d["gen"] <= done)]
            self._sni_gen = getattr(self, "_sni_gen", 0) + 1
            sent.append({"gen": self._sni_gen, "clients": {k: x for k, x in ready.items() if not k.startswith("up:")},
                         "exits": sorted(k[3:] for k in ready if k.startswith("up:"))})
            self._sni_sent = sent
        return sent

    def _names_of(self, lid: str) -> str:
        """Отпечаток содержимого списка доменов; файл прежний — без чтения. Свои соединения по нему сравнивает сам посредник
        (Sniffer.relist), а решения QUIC по имени живут в ядре — их у клиентов этого списка убирает _run_drops."""
        try:
            m = os.path.getmtime(p := domains.path_for(lid))
        except OSError:
            return ""
        memo = self.__dict__.setdefault("_names_memo", {})
        if memo.get(lid, (None,))[0] != m:
            try:
                with open(p, "rb") as f:
                    memo[lid] = (m, hashlib.sha256(f.read()).hexdigest())
            except OSError:
                return ""
        return memo[lid][1]

    def _sync_sni(self, t: system.Target, st: dict) -> int | None:
        """Держит sniproxy.py запущенным, пока в правилах есть списки доменов.
        → порт для nftables или None (правила по доменам сейчас не действуют)."""
        self._sni_wait, self._names_now = False, {}
        gp, cps = self._policies(st)
        up_nums = {u["num"] for u in self._up_list(st)}
        policies, client_map = nftgen.layout(gp, cps, up_nums, self.sticky_nums())
        marks = nftgen.sniff_marks(policies, self._sniff_slots)
        if not marks:
            self._stop_sni()
            self.sni_state = None
            self._sni_retry = 0.0           # остановили сами: правила вернутся — запустить сразу, без паузы после падения (Щ1.03)
            return None
        las = self.listen_addrs(t)
        if not las:
            self._stop_sni()
            self.sni_state = {"state": "error", "error": Msg("sni.no_addr", iface=t.iface)}
            # у интерфейса сервера ещё нет адреса (сервер поднимается: перезапуск, смена порта, обновление своего
            # контейнера) — посредник не упал, ему негде слушать: 80/443 и QUIC таких клиентов — в блок, как без панели
            # (sni_wait). Иначе интерфейс поднимался бы с правилами без блока до следующего прохода (проверка З)
            self._sni_wait = True
            self._sni_retry = 0.0           # остановили сами: когда адрес появится, запустить сразу, без паузы после падения
            return None
        # посредник один (правила общие), адресов — по протоколу (режим хоста, этап 2.3, часть 1в): каждый слушает свой,
        # и смена набора адресов (выключатель одного протокола) — SIGHUP, а не перезапуск: соединения клиентов другого
        # протокола не рвутся, его адрес не закрывается ни на миг
        listens = [a for _, a, _ in las]
        listen, net = las[0][1], las[0][2]
        cnets = []
        for _, _, n in las:
            if n not in cnets:
                cnets.append(n)
        if getattr(t, "kind", None) == "router":
            cnets = self.client_subnets(t, (listen, net))       # все входы маршрутизатора, как было
        if config.DRY_RUN:
            self.sni_state = {"state": "on", "listen": listen, "listens": listens}
            return config.SNI_PROXY_PORT
        lids = sorted({lid for n in marks for l, _ in policies[n]["domain"] for lid in l})
        files = {lid: domains.path_for(lid) for lid in lids}
        self._names_now = {lid: self._names_of(lid) for lid in lids}        # имена в списке сменились — смена пути (_run_drops)
        # правила по адресам этих политик — для учёта: куда ушло соединение без совпадения по
        # домену (те же правила проверяет цепочка q_* в nftables)
        nets = sorted({lid for n in marks for l, _ in policies[n]["rules"] for lid in l})
        cidrs = {lid: lists.path_for(lid) for lid in nets if os.path.exists(lists.path_for(lid))}
        # учёт по правилам (1.24.0): номер правила у строки (и у «По умолчанию») — sniproxy.py считает байты по нему
        lab = self.labels_on()

        def slot(p: dict, key: str, i: int) -> int | None:
            ks = p.get(key) if lab else None
            return ks[i] if ks and i < len(ks) else None
        # ограничение скорости правила (1.24.0): номер в битах RULE_LIM_MASK меток сокетов посредника — только когда в
        # ядре уже стоит набор с rl_lab, которая их снимает (иначе такие сокеты отбросит c_guard_post)
        rlim = lab and getattr(self, "_rlim_key", None) == t.key

        def lim(p: dict, key: str, i: int) -> int:
            js = p.get(key) if rlim else None
            j = js[i] if js and i < len(js) else None
            return (int(j) + 1) << config.RULE_LIM_SHIFT if j is not None else 0
        acct = lambda p: {"rules": [[l, self._acct_label(st, o), *([k] if (k := slot(p, "slots", i)) is not None else []),
                                     *([b] if (b := lim(p, "lims", i)) and k is not None else [])]
                                    for i, (l, o) in enumerate(p["rules"])],
                          "default": self._acct_label(st, p["default"]),
                          **({"slot": config.RULE_DEFAULT_SLOT} if lab and p.get("slots") is not None else {})}
        # номер правила в вердикте QUIC — только когда в ядре уже стоит набор с цепочкой q_lab, которая его снимает
        qlab = lab and getattr(self, "_qlab_key", None) == t.key

        def qmark(p: dict, i: int, o: str) -> int:
            m = self._quic_mark(st, o)
            k = slot(p, "dslots", i)
            if qlab and m and m != config.MARK_BLOCK and k is not None:
                m |= ((int(k) + 1) << config.QUIC_SLOT_SHIFT) | lim(p, "dlims", i)
            return m
        by_net = {net_: client_map["@" + p] for p, net_ in sorted(self.proto_nets(t).items())
                  if client_map.get("@" + p, "p_global") != "p_global"}
        # программа выходов SOCKS5: куда отдавать соединения и какие выходы — её (сайт не из списков, а правила по адресам ведут в
        # такой выход — клиента забирает она)
        runs = sorted(self.sox_runs())
        mem = sox.tcp_mem()
        cfg = {"listen": listen if len(listens) == 1 else listens, "port": config.SNI_PROXY_PORT, "clients": net,
               "stats": SNI_STATS, "beat": SNI_BEAT, "client_nets": cnets,
               "lists": files, "cidrs": cidrs, **({"sox": {"path": sox.SOX_HAND, "exits": runs}} if runs else {}),
               **({"tcp_mem": mem} if mem else {}),
               # общие политики протоколов, которые не как у AmneziaWG (этап 3.1, часть 2), — по подсети клиента; тогда и личные —
               # все, и без правил по доменам: иначе такой клиент нашёлся бы в политике своего протокола
               "client_policy": {ip: n for ip, n in client_map.items() if not ip.startswith("@") and (n in marks or by_net)},
               **({"net_policy": by_net} if by_net else {}),
               "quic": {"queue": config.QUIC_QUEUE, "pass": config.QUIC_PASS_MARK, "block": config.MARK_BLOCK},
               "policies": {n: {"mark": m, "rules": [{"lists": l, "to": {**self._sni_target(st, o),
                                                                    **({"lim": b} if (b := lim(policies[n], "dlims", i)) else {})},
                                                      "qmark": qmark(policies[n], i, o),
                                                      **({"slot": k} if (k := slot(policies[n], "dslots", i)) is not None
                                                         else {})}
                                                     for i, (l, o) in enumerate(policies[n]["domain"])],
                                "acct": acct(policies[n])}
                            for n, m in marks.items()}}
        cfg["drop"] = self._sni_drops()
        mt = {lid: os.path.getmtime(p) if os.path.exists(p) else 0 for lid, p in {**files, **cidrs}.items()}
        h = _sha(json.dumps([cfg, mt], sort_keys=True))
        # адреса — не в ключе: их смена — SIGHUP (посредник открывает и закрывает слушающие сокеты сам)
        key = f"{t.key}|{config.SNI_PROXY_PORT}"
        d = self.sni
        if d and (d.key != key or d.proc.poll() is not None or self._sni_hung()):
            if d.key == key:
                self.event("warn", Msg("ev.sni_died"))
                # не дошёл до своего цикла (ни одного пульса — файл удаляется перед каждым запуском: порт занят, списки не
                # влезли в память) — не запустился, а не упал работающим (Л1.09)
                self._sni_no_start = not os.path.exists(SNI_BEAT)
                if not self._sni_no_start and clock() - d.started >= SNI_LIVED:
                    self._sni_retry = 0.0
            else:
                self._sni_retry = 0.0        # сеть сервера новая: посредник не падал — ждать нечего (Щ1.03)
            self._stop_sni()
            d = None
        if d is None or d.cfg_hash != h:
            fd = os.open(SNI_CONF + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(cfg, f)
            os.replace(SNI_CONF + ".tmp", SNI_CONF)
        if d is None:
            wait = SNI_PAUSE - (clock() - self._sni_retry) if self._sni_retry else 0     # 0.0 — запустить сразу
            if wait > 0:
                # посредник недавно уже запускали и он остановился: следующая попытка позже
                # (ошибку запуска с подробностями не затираем). Не смог запуститься — 80/443 и QUIC клиентов с правилами
                # по доменам в блок, как без панели (sni_wait): причина (занятый порт, память) держится часами, и всё это
                # время сайты из правил шли по «По умолчанию», с «Напрямую» — мимо выхода (Л1.09). Работающий посредник
                # упал и ждёт паузу — как раньше, правила по доменам не действуют (решение владельца 2026-11-29, З2)
                if getattr(self, "_sni_no_start", False):
                    self._sni_wait = True
                if not (self.sni_state and self.sni_state.get("state") == "error"
                        and getattr(self.sni_state.get("error"), "key", "") != "sni.restart_wait"):
                    self.sni_state = {"state": "error", "listen": listen,
                                      "error": Msg("sni.restart_wait", s=max(1, round(wait)))}
                return None
            self._sni_retry = clock()
            # пульс прошлого процесса устарел: с ним присмотр убил бы новый посредник через SNI_HANG,
            # если разбор больших списков при запуске дольше (без файла — только через SNI_HANG × 4)
            try:
                os.unlink(SNI_BEAT)
            except OSError:
                pass
            logp = os.path.join(LOG_DIR, "sniproxy.log")
            _trim_log(logp)
            with open(logp, "a") as logf:
                proc = subprocess.Popen(["nsenter", "-t", str(t.pid), "-n", "--", "python3", SNIPROXY, SNI_CONF],
                                        stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            time.sleep(0.5)
            if proc.poll() is not None:
                try:
                    with open(logp) as f:
                        tail = f.read()[-300:].strip()
                except OSError:
                    tail = ""
                self.sni_state = {"state": "error", "listen": listen, "error": Msg("sni.start_failed", detail=tail)}
                if not getattr(self, "_sni_said", False):       # попытка — раз в минуту, а сказать — один раз (Ч6.20)
                    self._sni_said = True
                    self.event("error", Msg("ev.sni_failed", detail=tail))
                self._sni_no_start = self._sni_wait = True      # не запустился: веб этих клиентов — в блок (Л1.09)
                return None
            self.sni, self._sni_said = HelperRT(proc, key, h), False
            self._input_rule(t, "add")
        elif d.cfg_hash != h:
            d.proc.send_signal(signal.SIGHUP)       # перечитать настройки и списки
            d.cfg_hash = h
        self.sni_state = {"state": "on", "listen": listen, "listens": listens}
        return config.SNI_PROXY_PORT

    def sni_view(self) -> dict | None:
        """Для интерфейса: состояние и счётчики sniproxy.py."""
        if not self.sni_state:
            return None
        v = dict(self.sni_state)
        v["strict"] = self.strict_on
        if self.sni and not config.DRY_RUN:
            s = self.sni_stats()
            v.update({k: s.get(k) for k in ("conns", "active", "matched", "errors", "by_list", "quic_matched")})
            # QUIC по имени: on — работает; иначе QUIC у этих клиентов блокируется, как раньше
            v["quic"] = "off" if self._quic_nft is False else ("on" if s.get("quic") == "on" else s.get("quic"))
        elif config.DRY_RUN:
            v["quic"] = "on"
        return v
