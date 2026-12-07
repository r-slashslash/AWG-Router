"""DNS на сервере (dnsproxy.py): куда идут запросы клиентов (выход клиента, выход правила по доменам),
запуск и присмотр."""
from __future__ import annotations

import ipaddress
import json
import os
import signal
import subprocess
import time

from .. import config, dnsaddr, domains, nftgen, protos, system
from ..i18n import Msg
from ..users import client_dns, dns_encrypt
from .common import APP_DIR, DNS_PORT, LOG_DIR, RUN_DIR, HelperRT, _sha, _trim_log, log

DNSPROXY = os.path.join(APP_DIR, "dnsproxy.py")
DNS_CONF = os.path.join(RUN_DIR, "dns.json")
DNS_STATS = os.path.join(RUN_DIR, "dns-stats.json")
DNS_SET_FILE = os.path.join(config.DATA_DIR, "dns-set.json")   # адреса набора фильтра по DNS для следующего запуска
DNS_LOG = "dnsproxy.log"
# DNS на сервере — программа на протокол (этап 2.3, часть 1в; устройство С11): в режиме хоста у каждого включённого
# сервера своя, на его адресе в туннеле; в режиме контейнера пока одна на всех (в маршрутизаторе — часть 2). Первая
# (AmneziaWG; в режиме контейнера — общая) — с прежними именами файлов (обновление берёт dns-set.json как был), у
# остальных — с именем протокола: dns-wg.json, dns-stats-wg.json, dns-set-wg.json, dnsproxy-wg.log
FIRST = "awg"


def inst_path(path: str, name: str) -> str:
    """Файл программы DNS name: у первой — path как есть, у остальных — с «-<имя>» перед расширением."""
    if name == FIRST:
        return path
    base, ext = os.path.splitext(path)
    return f"{base}-{name}{ext}"
# адреса имён шифрованного своего и запасного DNS (dns.google): разбирает панель в своей сети, заново — раз в
# NAME_EVERY, не разобралось — через NAME_RETRY (прежний адрес остаётся)
NAME_EVERY, NAME_RETRY = 600.0, 60.0


class DnsMixin:
    """DNS на сервере: dnsproxy.py (часть Engine). Программ — по протоколу (этап 2.3, часть 1в): dns_procs и dns_states —
    {имя: …}; dns и dns_state — о DNS на сервере целиком (первая программа или первое состояние; присвоение заменяет все:
    None — нет ни одной; так их ставят ошибка прохода, запуск движка и тесты)."""

    @property
    def dns_procs(self) -> dict:
        return self.__dict__.setdefault("_dns_procs", {})

    @property
    def dns_states(self) -> dict:
        return self.__dict__.setdefault("_dns_states", {})

    @property
    def dns(self):
        d = self.dns_procs
        return d.get(FIRST) or next(iter(d.values()), None)

    @dns.setter
    def dns(self, v) -> None:
        self.__dict__["_dns_procs"] = {} if v is None else {FIRST: v}

    @property
    def dns_state(self) -> dict | None:
        d = self.dns_states
        return d.get(FIRST) or next(iter(d.values()), None)

    @dns_state.setter
    def dns_state(self, v) -> None:
        self.__dict__["_dns_states"] = {} if v is None else {FIRST: v}

    def dns_plan(self, t: system.Target) -> list[dict]:
        """Программы DNS на сервере этого прохода: [{"name", "protos", "listen", "net", "nets"}]. Режим хоста — по
        протоколу на каждый адрес listen_addrs (выключенного протокола нет: его программа остановлена, остальные не
        тронуты); иначе — одна на всех (маршрутизатор: подсети всех входов)."""
        las = self.listen_addrs(t)
        if not las:
            return []
        if getattr(t, "kind", None) != "host":
            _, listen, net = las[0]
            return [{"name": FIRST, "protos": list(protos.PROTOS), "listen": listen, "net": net,
                     "nets": self.client_subnets(t, (listen, net))}]
        return [{"name": p, "protos": [p], "listen": a, "net": n, "nets": [n]} for p, a, n in las]

    def dns_selfs(self, t: system.Target, plan: list[dict]) -> list[str]:
        """Адреса DNS на сервере всех протоколов — и выключенных (из конфигов на диске): ни одна программа не спрашивает
        другую (общий сервер или свой DNS правила с таким адресом гонял бы запрос между ними по кругу), и выключатель
        одного протокола не меняет настройки программы другого (иначе — SIGHUP: сброс её соединений и запросов в пути)."""
        out = [p["listen"] for p in plan]
        if getattr(t, "kind", None) == "host" and not config.DRY_RUN:
            from .. import users, wginput
            la = self._conf_addr(system.server_of(t))
            out += [la[0]] if la else []
            try:
                sc = wginput.read_conf()
                a = users.panel_dns_addr(sc) if sc else None
            except Exception:  # noqa: BLE001
                a = None
            out += [a] if a else []
        return sorted(set(out))

    # ------------------------------------------------------ DNS для клиентов
    def dns_routes(self, st: dict) -> tuple[dict | None, dict]:
        """Путь запросов DNS: основной выход политики клиента (с резервированием, как у его
        трафика); у «По умолчанию — Блокировать» — как правила вели бы трафик к серверам DNS (dns_path, #65).
        → (путь по умолчанию, {IP клиента: путь}) — только отличающиеся от общего.
        Путь — {"mark", "tcp"} (метка выхода; через SOCKS5 — по TCP) или None — блок. Выход,
        которого сейчас нет среди запущенных, — тоже блок: метка без правила ip rule ушла бы
        напрямую."""
        gp, cps = self._policies(st)
        route = self._dns_route_fn(st)
        servers = client_dns(st["settings"])
        default = self.dns_path(st, None, gp["default"], route, servers)[0]
        pk_of = {c["ip"]: c["public_key"] for c in getattr(self, "clients", None) or () if c.get("ip")}
        routes = {}
        for ip, pol in cps.items():
            r = self.dns_path(st, pk_of.get(ip), pol["default"], route, servers)[0]
            if r != default:
                routes[ip] = r
        return default, routes

    def dns_path(self, st: dict, pk: str | None, eff, route, servers) -> tuple[dict | None, object]:
        """Путь запросов DNS клиента pk (None — общая политика), у которого выход по умолчанию после resolve — eff.
        → (путь {"mark", "tcp"} | None — отказ, выход пути после resolve).
        Выход есть — его путь. Блок по настройкам («По умолчанию» — «Блокировать», не балансировка) — путь, которым
        правила клиента вели бы трафик к самим серверам DNS (dns_block_path; решение владельца 2026-12-04, #65: иначе
        DNS на сервере отказывал во всех именах, и сайты правил «Напрямую» по адресам не открывались по имени). Временный
        блок (выход подключается или лежит, его резерв «Блокировать»; у балансировки — «Если все выходы недоступны») —
        отказ, как раньше: иначе имена уходили бы мимо выхода. Политика — policy_for: «По умолчанию» и правила берутся
        из неё, а не из общих настроек (у протоколов 1.27.0 они будут свои)."""
        r = route(eff)
        if r is not None:
            return r, eff
        pol = self.policy_for(st, pk)
        if pol["default"] != "block" or pol.get("balanced"):
            return None, "block"
        return self.dns_block_path(st, pol, pk, route, servers)

    def dns_block_path(self, st: dict, pol: dict, pk: str | None, route, servers) -> tuple[dict | None, object]:
        """Клиент с «По умолчанию — Блокировать» (#65): путь, которым его правила по адресам вели бы трафик к серверам
        DNS (servers — по порядку, как их спрашивает dnsproxy.py: следующий — только если не ответил предыдущий).
        Берётся первый сервер, к которому правила ведут не в блок: правило по адресам с ним — выход этого правила (как у
        трафика: балансировка, лимит, «Напрямую — адрес»); выход правила сейчас не работает — отказ (временный блок, как
        у «По умолчанию»), а не следующий сервер — тот мог бы увести имена мимо выхода. Правила по доменам не смотрятся:
        сервер DNS спрашивается по адресу, имени нет. Частные сети (nftgen.LOCAL_NETS) — напрямую с сервера, как трафик
        клиента туда; служебные адреса облака клиентам закрыты — как блок. Все серверы — в блок (правила «Блокировать»
        или ни одного правила) — «Напрямую», с самого сервера (основной исходящий адрес; не работает — отказ).
        Все серверы — одним путём: у dnsproxy.py путь — у клиента, а не у сервера."""
        dl = self.domain_lists(st)
        own = pol.get("own", False)
        link = ipaddress.IPv4Network(nftgen.LINK_LOCAL)
        local = [ipaddress.IPv4Network(n) for n in nftgen.LOCAL_NETS]
        for ip in servers:
            try:
                a = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if a in link or ip in nftgen.CLOUD_ADDRS:
                continue                # клиентам закрыты всегда (c_forward)
            if any(a in n for n in local):
                return {"mark": 0, "tcp": False}, "direct"      # частная сеть: с сервера при любых правилах
            hit = None
            for r in pol["rules"]:
                if not any(lid in dl for lid in r["lists"]) and any(self.matcher.contains(lid, ip) for lid in r["lists"]):
                    hit = r
                    break
            if hit is None or (hit.get("outbound") == "block" and not hit.get("balance")):
                continue                # ни одно правило («По умолчанию» — блок) или правило «Блокировать»
            out, _ = self.rule_out(st, hit, pk, own)
            eff = self.resolve(out, st)
            return route(eff), eff      # выход правила подключается, лежит, лимит — блок: отказ
        eff = self.resolve("direct", st)
        return route(eff), eff

    def _dns_route_fn(self, st: dict):
        """Выход после resolve → путь запроса DNS: {"mark", "tcp"} или None (блок; выход не запущен —
        тоже: метка без правила ip rule ушла бы напрямую)."""
        running = {r.num for r in self.rt.values()}
        kinds = {}
        for u in st["upstreams"]:
            try:
                kinds[u["num"]] = self.parsed(u).kind
            except Exception:  # noqa: BLE001
                pass

        def route(eff):
            if isinstance(eff, nftgen.Addr):        # «Напрямую — адрес»: DNS тем же путём, что и трафик клиента
                return {"mark": nftgen.addr_mark(eff.k), "tcp": False}
            if eff == "direct":
                return {"mark": 0, "tcp": False}
            if isinstance(eff, int) and (eff in running or config.DRY_RUN):
                return {"mark": nftgen.mark_for(eff), "tcp": kinds.get(eff) == "socks5"}
            return None
        return route

    def dns_domains(self, st: dict, with_set: bool) -> dict:
        """Правила по доменам для dnsproxy.py: имя из правила разбирается через выход правила.
        → {"lists": {id: файл}, "policies": {имя: [[списки, путь|None]]}, "clients": {IP: имя},
        "set": [таблица, набор] | None}. Путь None — обычным путём клиента (правило «блок», выход
        не работает, но без местного DNS: имя не должно уйти мимо выхода) и в набор адресов (with_set — режим
        «фильтр по DNS»).
        Имена политик — из nftgen.layout, как у nftables и sniproxy.py."""
        gp, cps = self._policies(st)
        up_nums = {u["num"] for u in self._up_list(st)}
        policies, client_map = nftgen.layout(gp, cps, up_nums, self.sticky_nums())
        route = self._dns_route_fn(st)
        pols = {}
        for n, p in policies.items():
            rules = []
            if p.get("dns"):
                # со своим DNS — все правила по сайтам по порядку: [списки, путь|None, серверы, в набор?].
                # «В набор» — только правила, по которым nftables ведёт адреса в sniproxy.py (p["domain"]):
                # адрес правила, выброшенного там, в наборе увёл бы соединение в обработчик без правила
                in_dom = {tuple(l) for l, _ in p.get("domain") or ()}
                for lids, o, servers in p["dns"]:
                    eff = self.resolve(o, st)
                    r = route(eff) if eff != "block" else None
                    rules.append([list(lids), r, self.dns_entries(servers, _system(r)),
                                  with_set and tuple(lids) in in_dom])
            else:
                for lids, o in p.get("domain") or ():
                    eff = self.resolve(o, st)
                    r = route(eff) if eff != "block" else None
                    # и без пути (выход подключается, лежит, «блок»): dnsproxy.py должен знать, что имя — из
                    # правила, иначе спросил бы его у запасного DNS «напрямую» мимо выхода (direct_fallback)
                    rules.append([list(lids), r])
            if rules:
                pols[n] = rules
        lids = sorted({lid for rules in pols.values() for rule in rules for lid in rule[0]})
        # все клиенты со своей политикой, а не только с правилами по доменам: клиента, которого здесь
        # нет, dnsproxy.py считает клиентом общей политики и разбирал бы имена через её выходы
        return {"lists": {lid: domains.path_for(lid) for lid in lids}, "policies": pols,
                "clients": dict(client_map),
                "set": [nftgen.DOM_TABLE, nftgen.DOM_SET] if with_set and pols else None}

    def dns_entries(self, entries, direct: bool = True) -> list[str]:
        """Записи своего или запасного DNS для dnsproxy.py. На пути «напрямую» с адреса системы у имени шифрованного
        сервиса — его адрес (dnsaddr.for_proxy; из кэша, устаревшие и новые разбираются здесь, не дольше
        dnsaddr.LOOKUP_TIMEOUT): панель в сети хоста выходит с того же адреса. На пути через выход и «Напрямую — адрес»
        (direct=False) панель имя не разбирает: её запрос ушёл бы с сервера мимо выхода (владелец 2026-11-26) или с адреса
        системы, а не с выбранного (проверка 1.25.0, А11) — адрес найдёт dnsproxy.py тем же путём (_name_addr)."""
        entries = [e for e in entries or () if isinstance(e, str)]
        ips = self.dns_lookup(dnsaddr.names(entries)) if direct else {}
        return [dnsaddr.for_proxy(e, ips) for e in entries]

    def dns_names_check(self, names, out: str) -> dict[str, str]:
        """Сохранение правила из панели: находятся ли имена шифрованного своего DNS — тем путём, которым пойдёт правило
        (out — его выход): через выход и «Напрямую — адрес» — запросом из сети сервера AWG с меткой пути (tgreq.py, как
        «Проверка маршрута»), «напрямую» с адреса системы — в сети панели (dns_lookup). Проверить нечем (выход не
        работает, блок, демо) — все имена «есть»."""
        names = list(names)
        if not names:
            return {}
        st = self.store.snapshot()
        try:
            eff = self.resolve(out, st)
        except Exception:  # noqa: BLE001  — неизвестный выход и т. п.: проверить нечем
            eff = "block"
        if config.DRY_RUN or eff == "block":
            return {n: "?" for n in names}
        if eff == "direct":
            return self.dns_lookup(names)
        t = getattr(self, "target", None)
        addr = isinstance(eff, nftgen.Addr)
        if not t or not addr and eff not in {r.num for r in self.rt.values()}:
            return {n: "?" for n in names}
        # через выход — с его меткой; «Напрямую — адрес» — с меткой адреса (с него, а не с адреса системы, А11)
        mark = nftgen.addr_mark(eff.k) if addr else nftgen.mark_for(eff)
        cache = self.__dict__.setdefault("_dns_via", {})      # (метка пути, имя) → (адрес | None, когда)
        now, got = time.monotonic(), {}
        for n in names:
            hit = cache.get((mark, n))
            if not hit or now - hit[1] > (NAME_EVERY if hit[0] else NAME_RETRY):
                ips = self.dns_via_mark(t, mark, n)
                hit = cache[(mark, n)] = (ips[0] if ips else None, now)
            if hit[0]:
                got[n] = hit[0]
        return got

    def dns_fallback(self, st: dict) -> list[str]:
        """Запасной DNS пути «напрямую» для dnsproxy.py: записи из настроек, если галочка включена; иначе — нет его."""
        s = st["settings"]
        return self.dns_entries(s.get("fallback_dns")) if s.get("fallback_dns_on") else []

    # адреса, которые в демо «умеют» DoH и DoT (остальные — как DNS провайдера: только без шифрования)
    DEMO_ENC = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "77.88.8.8", "77.88.8.1",
                "94.140.14.14", "94.140.15.15", "223.5.5.5", "223.6.6.6", "208.67.222.222", "208.67.220.220"}

    def dns_probe(self, servers, mode: str) -> dict[str, list[bool]]:
        """Сохранение «Сервера» (Л2.05): отвечают ли серверы DNS выбранным шифрованием и без него — из сети сервера AWG
        («напрямую», как их спрашивает DNS на сервере). {адрес: [шифрованием, без]}; проверить нечем — {}."""
        servers = list(servers)
        if config.DRY_RUN:
            return {s: [s in self.DEMO_ENC, True] for s in servers}
        t = getattr(self, "target", None)
        if not t or not servers:
            return {}
        try:
            p = t.ns(["python3", DNSPROXY, "--probe"], input=json.dumps({"servers": servers, "mode": mode}),
                     check=False, timeout=20)
            got = json.loads(p.stdout or "{}")
        except Exception as e:  # noqa: BLE001  — не проверилось: сохранять, как раньше
            log.info("dns probe: %s", e)
            return {}
        return {s: [bool(v[0]), bool(v[1])] for s, v in got.items() if isinstance(v, list) and len(v) == 2}

    def dns_lookup(self, names, fresh: bool = False) -> dict[str, str]:
        """Адреса имён шифрованного своего и запасного DNS: {имя: IPv4}, не разобранных нет. Из кэша; устаревшие (и все —
        с fresh) разбираются заново, прежний адрес остаётся, если не разобралось. Демо — любое имя (DEVELOPMENT.md)."""
        if config.DRY_RUN:
            return {n: "192.0.2.53" for n in names}
        cache = self.__dict__.setdefault("_dns_names", {})      # имя → (адрес | None, когда разбирали); тесты — __new__
        now = time.monotonic()
        stale = [n for n in names if fresh or n not in cache
                 or now - cache[n][1] > (NAME_EVERY if cache[n][0] else NAME_RETRY)]
        if stale:
            got = dnsaddr.lookup(stale)
            for n in stale:
                cache[n] = (got.get(n) or (cache.get(n) or (None,))[0], now)
        return {n: cache[n][0] for n in names if n in cache and cache[n][0]}

    def _stop_dns(self, names=None) -> None:
        """Остановить программы DNS на сервере: names — их имена (None — все)."""
        procs = self.dns_procs
        for name in list(procs) if names is None else [n for n in names if n in procs]:
            d = procs.pop(name)
            self.dns_states.pop(name, None)
            if d and d.proc.poll() is None:
                d.proc.terminate()
                try:
                    d.proc.wait(5)
                except subprocess.TimeoutExpired:
                    d.proc.kill()

    def _dns_hung(self, name: str = FIRST) -> bool:
        """Процесс жив, но цикл событий стоит: счётчики (пишет каждые 15 с) давно не обновлялись."""
        d = self.dns_procs.get(name)
        if not d or time.time() - d.started < 120:
            return False
        try:
            with open(inst_path(DNS_STATS, name)) as f:
                s = json.load(f)
        except (OSError, ValueError):
            return False
        return s.get("pid") == d.proc.pid and time.time() - float(s.get("at") or 0) > 120

    @staticmethod
    def dom_sets(t: system.Target) -> dict[str, str]:
        """Наборы «фильтра по DNS» по интерфейсу клиентов: режим хоста — у каждого протокола свой (его пишет своя программа
        DNS на сервере; общий набор — одна программа укорачивала бы срок адреса, записанного другой), иначе — один."""
        if getattr(t, "kind", None) != "host":
            return {t.iface: nftgen.dom_set("awg")}
        return {i: nftgen.dom_set("wg" if i == config.WG_IFACE else "awg") for i in system.client_ifaces(t)}

    def _sync_dom_table(self, t: system.Target, st: dict, force: bool = False) -> None:
        """Своя таблица набора «фильтра по DNS» (nftgen.dom_ruleset, Л8.09) — пока фильтр выбран и DNS на сервере
        включён, и в окне «полчаса перехвата», и пока посредник лежит: записи адресов в набор тогда проходят, и после окна
        адреса уже на месте (раньше в окне набора не было, каждая запись падала ошибкой в журнал — Л9.10). Ставится раз
        на цель и интерфейс, заново — когда пересоздаётся таблица панели (force: правила могли сбросить целиком); набор
        при этом остаётся с адресами. Новый набор (его не было) — dnsproxy.py возвращает живые адреса (SIGUSR1)."""
        want = self.dom_filter(st)
        sets = self.dom_sets(t) if want else {}
        key = (t.key, tuple(sorted(sets.items()))) if want else None
        if key == getattr(self, "_dom_key", None) and not force:
            return
        if not want:
            t.ns(["nft", "delete", "table", "ip", nftgen.DOM_TABLE], check=False)
            self._dom_key = None
            return
        fresh = any(t.ns(["nft", "list", "set", "ip", nftgen.DOM_TABLE, n], check=False).returncode != 0
                    for n in sorted(set(sets.values())))
        path = os.path.join(RUN_DIR, "dom.nft")
        with open(path, "w") as f:
            f.write(nftgen.dom_ruleset(system.client_ifaces(t), sets))
        t.ns(["nft", "-f", path], timeout=30)
        self._dom_key = key
        if fresh:
            for d in self.dns_procs.values():
                if d.proc.poll() is None:
                    try:
                        d.proc.send_signal(signal.SIGUSR1)
                    except OSError:
                        pass

    def _sync_dns(self, t: system.Target, st: dict) -> None:
        """Держит dnsproxy.py запущенным, пока DNS панели включён в настройках: в режиме хоста — программу на каждый
        включённый протокол на его адресе (этап 2.3, часть 1в), иначе — одну."""
        if not st["settings"].get("panel_dns"):
            if self.dns_procs:
                self._stop_dns()
                self._input_rule(t, "del", [("udp", DNS_PORT), ("tcp", DNS_PORT)])
            self.dns_state = None
            if not config.DRY_RUN:
                for name in protos.PROTOS:
                    try:
                        os.unlink(inst_path(DNS_SET_FILE, name))  # адреса сайтов из правил больше не нужны (З8)
                    except OSError:
                        pass
            return
        if not isinstance(getattr(self, "_dns_retry", None), dict):
            self._dns_retry = {}
        plan = self.dns_plan(t)
        if not plan:
            self._stop_dns()
            self._dns_retry = {}            # остановили сами (адреса ещё нет): когда появится — запустить сразу
            self.dns_state = {"state": "error", "error": Msg("dns.no_addr", iface=t.iface)}
            return
        # программа выключенного протокола — прочь; программы остальных не трогаются (этап 2.3, часть 1в)
        gone = [n for n in self.dns_procs if n not in {p["name"] for p in plan}]
        self._stop_dns(gone)
        for n in [n for n in self.dns_states if n not in {p["name"] for p in plan}]:
            self.dns_states.pop(n, None)
        for n in gone:
            self._dns_retry.pop(n, None)
        if config.DRY_RUN:
            for p in plan:
                self.dns_states[p["name"]] = {"state": "on", "listen": p["listen"], "protos": p["protos"],
                                              "encrypt": dns_encrypt(st["settings"])}
            return
        default, routes = self.dns_routes(st)
        dom = self.dns_domains(st, self.dom_filter(st))
        enc = dns_encrypt(st["settings"])
        selfs = self.dns_selfs(t, plan)
        host = getattr(t, "kind", None) == "host"
        sets = self.dom_sets(t)
        mt = {f: os.path.getmtime(f) if os.path.exists(f) else 0 for f in dom["lists"].values()}
        for p in plan:
            name, listen = p["name"], p["listen"]
            if host:
                # программа протокола отвечает только его клиентам (перехват ведёт их запросы к ней): и пути, и клиенты
                # правил по доменам — только его подсети; настройки DNS пока общие (свои у протокола — часть 2)
                nets = [ipaddress.ip_network(n, strict=False) for n in p["nets"]]
                mine = lambda ip: _in(ip, nets)        # noqa: E731
                p_routes = {ip: r for ip, r in routes.items() if mine(ip)}
                p_dom = {**dom, "clients": {ip: n for ip, n in dom["clients"].items() if mine(ip)}}
                if p_dom.get("set"):
                    p_dom["set"] = [nftgen.DOM_TABLE, sets.get(self.iface_of(t, name), nftgen.dom_set(name))]
            else:
                p_routes, p_dom = routes, dom
            cfg = {"listen": listen, "port": DNS_PORT, "clients": p["net"], "stats": inst_path(DNS_STATS, name),
                   "client_nets": p["nets"],
                   "upstreams": client_dns(st["settings"]), "encrypt": enc,
                   "default": default, "routes": p_routes, "dom": p_dom,
                   # запасной DNS пути «напрямую» (1.25.0 — галочкой и вручную, при любом шифровании): серверы DNS из
                   # настроек не отвечают — имена клиентов, которые идут напрямую (и «Напрямую — адрес», его метки —
                   # addr_marks), спрашиваются у него тем же путём
                   "direct_fallback": self.dns_fallback(st),
                   "addr_marks": [nftgen.ADDR_LO, nftgen.ADDR_HI],
                   # живые адреса «фильтра по DNS» переживают перезапуск и обновление панели (папка данных, З8)
                   "set_file": inst_path(DNS_SET_FILE, name),
                   # запись адресов в набор — через netlink, без программы nft (она читает все списки сетей, Л8.09)
                   "set_nl": True}
            others = [a for a in selfs if a != listen]
            if others:
                cfg["self"] = others            # адреса DNS на сервере других протоколов: их не спрашивать
            self._run_dns(t, name, p, cfg, mt)

    def _run_dns(self, t: system.Target, name: str, p: dict, cfg: dict, mt: dict) -> None:
        """Одна программа DNS на сервере: запустить, перечитать настройки (SIGHUP) или оставить как есть."""
        listen, conf = p["listen"], inst_path(DNS_CONF, name)
        h = _sha(json.dumps([cfg, mt], sort_keys=True))
        key = f"{t.key}|{listen}"
        d = self.dns_procs.get(name)
        if d and (d.key != key or d.proc.poll() is not None or self._dns_hung(name)):
            if d.key == key:
                self.event("warn", Msg("ev.dns_died"))
            self._stop_dns([name])
            d = None
        if d is None or d.cfg_hash != h:
            with open(conf + ".tmp", "w") as f:
                json.dump(cfg, f)
            os.replace(conf + ".tmp", conf)
        state = {"state": "on", "listen": listen, "protos": p["protos"], "encrypt": cfg["encrypt"]}
        if d is None:
            if time.time() - self._dns_retry.get(name, 0.0) < 60:
                return
            self._dns_retry[name] = time.time()
            logp = os.path.join(LOG_DIR, inst_path(DNS_LOG, name))
            _trim_log(logp)
            with open(logp, "a") as logf:
                proc = subprocess.Popen(["nsenter", "-t", str(t.pid), "-n", "--", "python3", DNSPROXY, conf],
                                        stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            time.sleep(0.5)
            if proc.poll() is not None:
                try:
                    with open(logp) as f:
                        tail = f.read()[-300:].strip()
                except OSError:
                    tail = ""
                self.dns_states[name] = {"state": "error", "listen": listen, "protos": p["protos"],
                                         "error": Msg("dns.start_failed", detail=tail)}
                self.event("error", Msg("ev.dns_failed", detail=tail))
                return
            self.dns_procs[name] = HelperRT(proc, key, h)
            self._input_rule(t, "add", [("udp", DNS_PORT), ("tcp", DNS_PORT)])
        elif d.cfg_hash != h:
            d.proc.send_signal(signal.SIGHUP)       # перечитать пути и серверы
            d.cfg_hash = h
        self.dns_states[name] = state

    def dns_listen(self) -> list[str]:
        """Адреса, на которых сейчас слушает DNS на сервере (все протоколы; пусто — выключен или не запустился)."""
        return [d["listen"] for d in self.dns_states.values() if d.get("state") == "on" and d.get("listen")]

    def dns_addr(self, proto: str = "awg") -> str | None:
        """Адрес DNS на сервере, который отвечает клиентам протокола (None — не слушает): в режиме хоста — его программа,
        в режиме контейнера — общая в маршрутизаторе."""
        for d in self.dns_states.values():
            if d.get("state") == "on" and proto in (d.get("protos") or [FIRST]):
                return d.get("listen")
        return None

    def dns_view(self) -> dict | None:
        """Для интерфейса: состояние и счётчики DNS на сервере. Программ несколько (режим хоста, этап 2.3, часть 1в) —
        одна сводка: состояние и адрес первой, счётчики — сумма, «не отвечают» и запасной — у любой (настройки пока общие);
        by_proto — состояние и адрес у каждого протокола (вкладка «Сервер» по протоколам — часть 4)."""
        if not self.dns_states:
            return None
        views = {n: self._dns_view_of(n, st) for n, st in self.dns_states.items()}
        first = FIRST if FIRST in views else next(iter(views))
        v = dict(views[first])
        v.pop("protos", None)
        if len(views) > 1:
            for k in ("queries", "cached", "errors", "refused", "cache"):
                nums = [x.get(k) for x in views.values() if isinstance(x.get(k), (int, float))]
                if nums:
                    v[k] = sum(nums)
            for x in views.values():
                if x.get("upstream_error") and not v.get("upstream_error"):
                    v["upstream_error"] = x["upstream_error"]
                if x.get("direct_down"):
                    v["direct_down"] = True
            fbs = [x.get("fallback") for x in views.values()]
            if "down" in fbs:
                v["fallback"] = "down"
            elif "used" in fbs:
                v["fallback"] = "used"
            v["by_proto"] = {p: {"state": x.get("state"), "listen": x.get("listen")}
                             for x in views.values() for p in x.get("protos") or [FIRST]}
        return v

    def _dns_view_of(self, name: str, state: dict) -> dict:
        """Состояние и счётчики одной программы DNS на сервере."""
        v = dict(state)
        d = self.dns_procs.get(name)
        if d and not config.DRY_RUN:
            try:
                with open(inst_path(DNS_STATS, name)) as f:
                    s = json.load(f)
                if s.get("pid") == d.proc.pid:
                    v.update({k: s.get(k) for k in ("queries", "cached", "errors", "refused", "cache")})
                    # серверы DNS не отвечают: последняя ошибка свежее последнего ответа (за 5 минут)
                    err_at = float(s.get("last_error_at") or 0)
                    if err_at > float(s.get("last_ok") or 0) and time.time() - err_at < 300:
                        v["upstream_error"] = s.get("last_error") or "?"
                    # серверы DNS не отвечают на пути «напрямую» — с адреса системы или с любого «Напрямую — адрес»
                    # (последняя попытка — неудачная, за 15 минут); с запасным DNS — ответил ли он (fallback: "used" —
                    # сейчас имена ищет он, "down" — и он не отвечает)
                    # пути — по метке (str), у адреса системы — "0"
                    paths = {"0": (s.get("direct_ok_at"), s.get("direct_fail_at")), **(s.get("addr_direct") or {})}
                    down = {m for m, (o, f) in paths.items() if _down(o, f)}
                    if down:
                        v["direct_down"] = True
                    # Запасной — у тех путей, где общие не отвечают: только вместе с «Серверы DNS не отвечают напрямую»
                    # (когда общие снова отвечают, запасной больше не спрашивают, и строка висела до 15 минут, Д8) и
                    # только у того же пути (Е6 проверки исправлений П31: при двух «Напрямую — адрес» строка «Запасной DNS
                    # тоже не отвечает» шла по чужому пути, хотя имена «не отвечающего» шли через его исправный запасной)
                    fbs = [of for m, of in (s.get("fb_paths") or {}).items() if m in down]
                    if s.get("fallback") and any(_down(o, f) for o, f in fbs):
                        v["fallback"] = "down"
                    elif s.get("fallback") and \
                            any(float(o or 0) > float(f or 0) and time.time() - float(o or 0) < 900 for o, f in fbs):
                        v["fallback"] = "used"
            except (OSError, ValueError, TypeError):
                pass
        return v


def _in(ip: str, nets) -> bool:
    """Адрес клиента — в одной из подсетей."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def _down(ok_at, fail_at) -> bool:
    """Последняя попытка — неудачная, и не раньше 15 минут назад."""
    f = float(fail_at or 0)
    return f > float(ok_at or 0) and time.time() - f < 900


def _system(route) -> bool:
    """Путь запросов DNS — «напрямую» с адреса системы (метка 0): только на нём адрес имени сервиса DNS ищет панель."""
    return bool(route) and not route.get("mark")
