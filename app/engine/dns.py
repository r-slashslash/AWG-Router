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
DNS_LOG = "dnsproxy.log"
# DNS на сервере — программа на протокол (устройство С11: «упала одна — у другого протокола имена работают»; режим хоста —
# этап 2.3, часть 1в, режим контейнера — часть 2б): у каждого включённого сервера, у которого включён его «DNS на сервере»,
# своя, со своими серверами DNS и шифрованием (Р2). Первая (AmneziaWG) — с прежними именами файлов, у остальных — с именем
# протокола: dns-wg.json, dns-stats-wg.json, dnsproxy-wg.log
FIRST = "awg"
# порт программы протокола в маршрутизаторе (режим контейнера, часть 2б): все слушают адрес маршрутизатора в связи, у каждой
# свой порт — у AmneziaWG прежний 53, у остальных DNS_PORT_EXTRA + номер протокола в protos.PROTOS (WireGuard — 10053, вход
# SOCKS5 этапа 2.4 — 10054); страж входа ведёт порт 53 своих клиентов к порту своего протокола. Режим хоста — 53 у всех:
# у каждой программы свой адрес (сервер протокола в туннеле)
DNS_PORT_EXTRA = 10052
# с: сервер DNS в конце очереди своего пути (вариант В, этап 2.3, часть 2д) — строка на «Сервере», только если он там уже
# столько: на «мигающем» пути (часть ответов теряется) сервер то уходит, то возвращается, и строка не должна пугать мигом
DNS_LAST_SHOW = 60.0


def dns_port(proto: str, router: bool) -> int:
    """Порт DNS на сервере протокола: в маршрутизаторе — свой у каждого (DNS_PORT_EXTRA), иначе 53."""
    if not router or proto == FIRST or proto not in protos.PROTOS:
        return DNS_PORT
    return DNS_PORT_EXTRA + protos.PROTOS.index(proto)


def pdns_on(st: dict, proto: str) -> bool:
    """«DNS на сервере» протокола включён (Р2: у каждого свой; у AmneziaWG — settings.panel_dns, у остальных —
    settings.<протокол>.panel_dns)."""
    return bool(protos.get(st, proto, "panel_dns"))


def pdns_any(st: dict) -> bool:
    """Хоть у одного протокола включён «DNS на сервере»."""
    return any(pdns_on(st, p) for p in protos.PROTOS)



def _dns_msg(key: str, p: dict, **kw) -> Msg:
    """Событие о программе DNS на сервере (остановилась, не запустилась): у программы одного протокола — с его именем
    (этап 2.3, часть 4: у каждого протокола своя, и «DNS на сервере остановился» не говорил, у чьих клиентов), у общей
    (демо, подделки тестов) — прежний текст."""
    ps = p.get("protos") or []
    if len(ps) == 1:
        return Msg(key + "_of", proto=protos.TITLE.get(ps[0], ps[0]), **kw)
    return Msg(key, **kw)

def inst_path(path: str, name: str) -> str:
    """Файл программы DNS name: у первой — path как есть, у остальных — с «-<имя>» перед расширением."""
    if name == FIRST:
        return path
    base, ext = os.path.splitext(path)
    return f"{base}-{name}{ext}"
# адреса имён шифрованного своего DNS правил (dns.google): разбирает панель в своей сети, заново — раз в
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

    def dns_plan(self, t: system.Target, st: dict | None = None) -> list[dict]:
        """Программы DNS на сервере этого прохода: [{"name", "protos", "listen", "port", "addr", "net", "nets"}] — только
        протоколов, у которых «DNS на сервере» включён (st; None — у всех: где программы были бы). Программа отвечает
        только клиентам своего протокола; выключенного протокола нет — его программа остановлена, остальные не тронуты.
        Режим хоста (часть 1в) — на адресе сервера протокола в туннеле (listen_addrs), порт 53. Режим контейнера (часть
        2б) — в маршрутизаторе, на его адресе в связи, у каждой свой порт (dns_port); addr — адрес сервера протокола в VPN
        (10.8.1.0 или 10.8.1.1 у AmneziaWG, 10.8.2.1 у WireGuard): его клиенты пишут в конфиге, страж входа ведёт их порт
        53 к программе (С11, Р2). Демо и подделки тестов — одна на всех, как было (настройки — AmneziaWG)."""
        on = (lambda p: True) if st is None else (lambda p: pdns_on(st, p))
        kind = getattr(t, "kind", None)
        if kind == "router":
            ra = (getattr(t, "link", None) or {}).get("router")
            if not ra:
                return []
            return [{"name": p, "protos": [p], "listen": ra, "port": dns_port(p, True), "addr": self._vpn_addr(t, p),
                     "net": n, "nets": [n]} for p, how, n in system.client_groups(t) if how == "net" and on(p)]
        las = self.listen_addrs(t)
        if not las:
            return []
        if kind != "host":
            _, listen, net = las[0]
            if not on(FIRST):
                return []
            return [{"name": FIRST, "protos": list(protos.PROTOS), "listen": listen, "port": DNS_PORT, "addr": listen,
                     "net": net, "nets": self.client_subnets(t, (listen, net))}]
        return [{"name": p, "protos": [p], "listen": a, "port": DNS_PORT, "addr": a, "net": n, "nets": [n]}
                for p, a, n in las if on(p)]

    def _vpn_addr(self, t: system.Target, proto: str) -> str | None:
        """Адрес сервера протокола в VPN — из Address его конфига на диске (и у выключенного, и у остановленного)."""
        if proto == "wg":
            files = getattr(t, "wg_files", None)
            la = self._conf_addr(files) if files is not None else None
            if la is None:
                from .. import users, wginput
                try:
                    sc = wginput.read_conf()
                    return users.panel_dns_addr(sc) if sc else None
                except Exception:  # noqa: BLE001
                    return None
            return la[0]
        la = self._conf_addr(system.server_of(t))
        return la[0] if la else None

    def dns_selfs(self, t: system.Target, plan: list[dict]) -> list[str]:
        """Адреса DNS на сервере всех протоколов — и выключенных (из конфигов на диске): ни одна программа не спрашивает
        другую (общий сервер или свой DNS правила с таким адресом гонял бы запрос между ними по кругу), и выключатель
        одного протокола не меняет настройки программы другого (иначе — SIGHUP: сброс её соединений и запросов в пути)."""
        out = [p["listen"] for p in plan] + [p["addr"] for p in plan if p.get("addr")]
        if getattr(t, "kind", None) in ("host", "router") and not config.DRY_RUN:
            # и адреса серверов в VPN (режим контейнера, часть 2б: их пишут клиенты в конфигах; в маршрутизаторе по ним
            # ничего не отвечает — спрашивать нечего)
            for p in protos.PROTOS:
                a = self._vpn_addr(t, p)
                out += [a] if a else []
        return sorted(set(out))

    # ------------------------------------------------------ DNS для клиентов
    def dns_routes(self, st: dict, proto: str = FIRST, mine=None) -> tuple[dict | None, dict]:
        """Путь запросов DNS: основной выход политики клиента (с резервированием, как у его
        трафика); у «По умолчанию — Блокировать» — как правила вели бы трафик к серверам DNS (dns_path, #65) — к серверам
        DNS протокола proto (у каждого свои, Р2: их и спрашивает его программа).
        → (путь по умолчанию, {IP клиента: путь}) — только отличающиеся от общего; mine — только клиенты, для которых
        верно mine(IP) (клиенты программы протокола).
        Путь — {"mark", "tcp"} (метка выхода; через SOCKS5 — по TCP) или None — блок. Выход,
        которого сейчас нет среди запущенных, — тоже блок: метка без правила ip rule ушла бы
        напрямую. У «Блокировать» с серверами на разных путях — ещё "each": свой путь у каждого сервера (dns_block_path,
        этап 2.3, часть 2в)."""
        gp, cps = self._policies(st)
        route = self._dns_route_fn(st)
        servers = client_dns(protos.section(st, proto))
        default = self.dns_path(st, None, gp["default"], route, servers)[0]
        pk_of = {c["ip"]: c["public_key"] for c in getattr(self, "clients", None) or () if c.get("ip")}
        routes = {}
        for ip, pol in cps.items():
            if mine is not None and not mine(ip):
                continue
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
        DNS (servers — по порядку, как их спрашивает dnsproxy.py: следующий — только если не ответил предыдущий). У
        каждого сервера — свой путь (дорогой вариант #65, этап 2.3, часть 2в; dns_block_legs): путь — {"mark", "tcp"}
        первого сервера и "each": [[сервер, метка, tcp], …] — серверы, которые спрашивать, каждый своим путём. Все
        спрашиваемые серверы одним путём (все через одно правило, все «Напрямую», когда все в блоке) — просто этот путь,
        как у всех клиентов. Первый же сервер с временным блоком — отказ (None), как раньше.
        → (путь | None, выход первого сервера после resolve)."""
        legs = self.dns_block_legs(st, pol, pk, route, servers)
        ip0, p0, e0 = legs[0]
        if ip0 is None or p0 is None:
            return p0, e0               # все в блоке — «Напрямую» у всех; или временный блок у первого — отказ
        if [ip for ip, _, _ in legs] == list(servers) and all(p == p0 for _, p, _ in legs):
            return p0, e0               # все серверы — одним путём: как у остальных клиентов (тот же ключ кэша)
        return {**p0, "each": [[ip, int(p["mark"]), bool(p["tcp"])] for ip, p, _ in legs]}, e0

    def dns_block_legs(self, st: dict, pol: dict, pk: str | None, route, servers) -> list[tuple]:
        """Пути к серверам DNS клиента с «По умолчанию — Блокировать» (#65): [(сервер, путь, выход после resolve)] по
        порядку servers — только тех, к которым правила по адресам ведут не в блок; у каждого — путь его правила (как у
        трафика: выход, балансировка, лимит, «Напрямую», «Напрямую — адрес»). Правило «Блокировать» или ни одного правила
        («По умолчанию» — блок) — сервер не спрашивается: трафик к нему правила не пускают. Частные сети
        (nftgen.LOCAL_NETS) — напрямую с сервера, как трафик клиента туда; служебные адреса облака клиентам закрыты — как
        блок. Правила по доменам не смотрятся: сервер DNS спрашивается по адресу, имени нет.
        **Временный блок** у сервера (выход правила подключается, лежит с резервом «Блокировать», лимит с «Блокировать») —
        список кончается перед ним: дальше серверы не спрашиваются (отказ, а не следующий сервер — тот увёл бы имена мимо
        выхода, решение владельца 2026-12-04 08:41, «в силе у каждого пути»); у первого же сервера — [(сервер, None,
        выход)]: отказ во всём. Все серверы в блоке — [(None, путь «Напрямую», выход)]: все серверы с самого сервера
        (основной исходящий адрес; не работает — путь None, отказ)."""
        dl = self.domain_lists(st)
        own = pol.get("own", False)
        link = ipaddress.IPv4Network(nftgen.LINK_LOCAL)
        local = [ipaddress.IPv4Network(n) for n in nftgen.LOCAL_NETS]
        legs = []
        for ip in servers:
            try:
                a = ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            if a in link or ip in nftgen.CLOUD_ADDRS:
                continue                # клиентам закрыты всегда (c_forward)
            if any(a in n for n in local):
                legs.append((ip, {"mark": 0, "tcp": False}, "direct"))      # частная сеть: с сервера при любых правилах
                continue
            hit = None
            for r in pol["rules"]:
                if not any(lid in dl for lid in r["lists"]) and any(self.matcher.contains(lid, ip) for lid in r["lists"]):
                    hit = r
                    break
            if hit is None or (hit.get("outbound") == "block" and not hit.get("balance")):
                continue                # ни одно правило («По умолчанию» — блок) или правило «Блокировать»
            out, _ = self.rule_out(st, hit, pk, own)
            eff = self.resolve(out, st)
            path = route(eff)
            if path is None:            # выход правила подключается, лежит, лимит — временный блок
                return legs or [(ip, None, eff)]
            legs.append((ip, path, eff))
        if legs:
            return legs
        eff = self.resolve("direct", st)
        return [(None, route(eff), eff)]

    def dns_paths(self, st: dict, pk: str | None, eff, route, servers) -> list[tuple]:
        """Пути запросов DNS клиента по порядку серверов — для «Проверки маршрута» (resolve_name): [(путь, выход после
        resolve)] без повторов; [] — отказ. У клиента с выходом — один путь (dns_path); у «По умолчанию — Блокировать» —
        пути его серверов (dns_block_legs), как их спрашивает dnsproxy.py: следующий — если не ответил предыдущий."""
        r = route(eff)
        if r is not None:
            return [(r, eff)]
        pol = self.policy_for(st, pk)
        if pol["default"] != "block" or pol.get("balanced"):
            return []
        out = []
        for _, path, e in self.dns_block_legs(st, pol, pk, route, servers):
            if path is None:
                break
            if all(path != p for p, _ in out):
                out.append((path, e))
        return out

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

    def dns_domains(self, st: dict) -> dict:
        """Правила по доменам для dnsproxy.py: имя из правила разбирается через выход правила.
        → {"lists": {id: файл}, "policies": {имя: [[списки, путь|None]]}, "clients": {IP: имя}}. Путь None — обычным
        путём клиента (правило «блок», выход не работает): своего DNS правила такое имя не спрашивает — оно не должно уйти
        мимо выхода. Имена политик — из nftgen.layout, как у nftables и sniproxy.py."""
        gp, cps = self._policies(st)
        up_nums = {u["num"] for u in self._up_list(st)}
        policies, client_map = nftgen.layout(gp, cps, up_nums, self.sticky_nums())
        route = self._dns_route_fn(st)
        pols = {}
        for n, p in policies.items():
            rules = []
            if p.get("dns"):
                # со своим DNS — все правила по сайтам по порядку: [списки, путь|None, серверы]
                for lids, o, servers in p["dns"]:
                    eff = self.resolve(o, st)
                    r = route(eff) if eff != "block" else None
                    rules.append([list(lids), r, self.dns_entries(servers, _system(r))])
            else:
                for lids, o in p.get("domain") or ():
                    eff = self.resolve(o, st)
                    r = route(eff) if eff != "block" else None
                    # и без пути (выход подключается, лежит, «блок»): dnsproxy.py должен знать, что имя — из правила
                    # (записи HTTPS и SVCB ему — «нет»: с ключами ECH правило не узнало бы сайт по имени)
                    rules.append([list(lids), r])
            if rules:
                pols[n] = rules
        lids = sorted({lid for rules in pols.values() for rule in rules for lid in rule[0]})
        # все клиенты со своей политикой, а не только с правилами по доменам: клиента, которого здесь
        # нет, dnsproxy.py считает клиентом общей политики и разбирал бы имена через её выходы
        return {"lists": {lid: domains.path_for(lid) for lid in lids}, "policies": pols,
                "clients": dict(client_map)}

    def dns_entries(self, entries, direct: bool = True) -> list[str]:
        """Записи своего DNS правила для dnsproxy.py. На пути «напрямую» с адреса системы у имени шифрованного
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
        """Адреса имён шифрованного своего DNS правил: {имя: IPv4}, не разобранных нет. Из кэша; устаревшие (и все —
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

    def _sync_dns(self, t: system.Target, st: dict) -> None:
        """Держит dnsproxy.py запущенным для каждого протокола, у которого включён «DNS на сервере» (Р2, С11): программа
        на протокол со своими серверами DNS, шифрованием и клиентами (этап 2.3, часть 1в — режим хоста, часть 2б — и
        маршрутизатор); выключили у одного — его программа остановлена, программы остальных не тронуты."""
        router = getattr(t, "kind", None) == "router"
        ports = sorted({dns_port(p, router) for p in protos.PROTOS})
        if not pdns_any(st):
            if self.dns_procs:
                self._stop_dns()
                self._input_rule(t, "del", [(k, port) for port in ports for k in ("udp", "tcp")])
            self.dns_state = None
            return
        if not isinstance(getattr(self, "_dns_retry", None), dict):
            self._dns_retry = {}
        plan = self.dns_plan(t, st)
        if not plan:
            self._stop_dns()
            self._dns_retry = {}            # остановили сами (адреса ещё нет): когда появится — запустить сразу
            if any(pdns_on(st, p) and self._proto_up(t, st, p) for p in protos.PROTOS):
                self.dns_state = {"state": "error", "error": Msg("dns.no_addr", iface=t.iface)}
            else:
                self.dns_state = None       # «DNS на сервере» — только у выключенного протокола: отвечать некому
            return
        # программа протокола, у которого его выключили или сервер выключен, — прочь; программы остальных не трогаются
        names = {p["name"] for p in plan}
        gone = [n for n in self.dns_procs if n not in names]
        self._stop_dns(gone)
        for n in [n for n in self.dns_states if n not in names]:
            self.dns_states.pop(n, None)
        for n in gone:
            self._dns_retry.pop(n, None)
        if config.DRY_RUN:
            for p in plan:
                sec = protos.section(st, p["name"])
                self.dns_states[p["name"]] = {"state": "on", "listen": p["listen"], "port": p["port"],
                                              "addr": p["addr"], "protos": p["protos"], "encrypt": dns_encrypt(sec)}
            return
        dom = self.dns_domains(st)
        selfs = self.dns_selfs(t, plan)
        shared = getattr(t, "kind", None) not in ("host", "router")       # демо и подделки тестов — одна на всех
        mt = {f: os.path.getmtime(f) if os.path.exists(f) else 0 for f in dom["lists"].values()}
        for p in plan:
            name, listen = p["name"], p["listen"]
            # настройки DNS — своего протокола (Р2): серверы, шифрование; у общей программы (демо) — AmneziaWG
            sec = protos.section(st, name)
            if shared:
                p_default, p_routes = self.dns_routes(st, name)
                p_dom = dom
            else:
                # программа протокола отвечает только его клиентам (перехват ведёт их запросы к ней): и пути, и клиенты
                # правил по доменам — только его подсети
                nets = [ipaddress.ip_network(n, strict=False) for n in p["nets"]]
                mine = lambda ip, nets=nets: _in(ip, nets)        # noqa: E731
                p_default, p_routes = self.dns_routes(st, name, mine)
                p_routes = {ip: r for ip, r in p_routes.items() if mine(ip)}
                p_dom = {**dom, "clients": {ip: n for ip, n in dom["clients"].items() if mine(ip)}}
            cfg = {"listen": listen, "port": p["port"], "clients": p["net"], "stats": inst_path(DNS_STATS, name),
                   "client_nets": p["nets"],
                   "upstreams": client_dns(sec), "encrypt": dns_encrypt(sec),
                   "default": p_default, "routes": p_routes, "dom": p_dom,
                   # пути «Напрямую — адрес» (их метки): у каждого пути «напрямую» своя проверка «серверы DNS не отвечают»
                   "addr_marks": [nftgen.ADDR_LO, nftgen.ADDR_HI]}
            # адреса DNS на сервере других протоколов и серверов в VPN: их не спрашивать. Свой адрес — только на своём
            # порту: в маршрутизаторе на том же адресе, но на 53, отвечает программа AmneziaWG — её тоже не спрашивать
            others = [a for a in selfs if a != listen or p["port"] != DNS_PORT]
            if others:
                cfg["self"] = others
            self._run_dns(t, name, p, cfg, mt)

    def _proto_up(self, t: system.Target, st: dict, proto: str) -> bool:
        """Сервер протокола включён (его клиентам есть кому отвечать): у AmneziaWG — не выключен, у остальных — выключатель."""
        if proto == FIRST:
            return not system.awg_is_off(t)
        return protos.is_on(st, proto)

    def _run_dns(self, t: system.Target, name: str, p: dict, cfg: dict, mt: dict) -> None:
        """Одна программа DNS на сервере: запустить, перечитать настройки (SIGHUP) или оставить как есть."""
        listen, conf, port = p["listen"], inst_path(DNS_CONF, name), p["port"]
        h = _sha(json.dumps([cfg, mt], sort_keys=True))
        key = f"{t.key}|{listen}"
        d = self.dns_procs.get(name)
        if d and (d.key != key or d.proc.poll() is not None or self._dns_hung(name)):
            if d.key == key:
                self.event("warn", _dns_msg("ev.dns_died", p))
            self._stop_dns([name])
            d = None
        if d is None or d.cfg_hash != h:
            with open(conf + ".tmp", "w") as f:
                json.dump(cfg, f)
            os.replace(conf + ".tmp", conf)
        state = {"state": "on", "listen": listen, "port": port, "addr": p.get("addr") or listen, "protos": p["protos"],
                 "encrypt": cfg["encrypt"]}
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
                self.dns_states[name] = {"state": "error", "listen": listen, "port": port, "protos": p["protos"],
                                         "error": Msg("dns.start_failed", detail=tail)}
                self.event("error", _dns_msg("ev.dns_failed", p, detail=tail))
                return
            self.dns_procs[name] = HelperRT(proc, key, h)
            self._input_rule(t, "add", [("udp", port), ("tcp", port)])
        elif d.cfg_hash != h:
            d.proc.send_signal(signal.SIGHUP)       # перечитать пути и серверы
            d.cfg_hash = h
        self.dns_states[name] = state

    def dns_listen(self) -> list[str]:
        """Адреса DNS на сервере сейчас (все протоколы; пусто — выключен или не запустился): где слушают программы и
        адреса серверов в VPN, которые их клиенты пишут в конфигах (режим контейнера). Свой DNS правила с таким адресом —
        отказ при сохранении (checks.rules): он спрашивал бы сам себя."""
        out = []
        for d in self.dns_states.values():
            if d.get("state") == "on":
                for a in (d.get("listen"), d.get("addr")):
                    if a and a not in out:
                        out.append(a)
        return out

    def pdns_view(self, st: dict) -> dict[str, bool]:
        """«DNS на сервере» у протоколов, чьи серверы сейчас включены, — для подсказок интерфейса (окно правила: свой DNS
        не действует у клиентов протокола без него; выход SOCKS5 без UDP): {протокол: включён}. Нет ни одного (демо до
        первого прохода, оба выключены) — AmneziaWG, как раньше."""
        t = getattr(self, "target", None)
        try:
            ps = list(dict.fromkeys(p for p, _, _ in system.client_groups(t))) if t is not None else []
        except Exception:  # noqa: BLE001
            ps = []
        return {p: pdns_on(st, p) for p in ps or [FIRST]}

    def dns_ports(self) -> list[int]:
        """Порты работающих программ DNS на сервере (входящие к ним разрешаются на интерфейсах клиентов)."""
        return sorted({int(d.get("port") or DNS_PORT) for n, d in self.dns_states.items()
                       if d.get("state") == "on" and n in self.dns_procs})

    def dns_addr(self, proto: str = "awg") -> str | None:
        """Адрес DNS на сервере для конфигов клиентов протокола (None — его программа не работает): в режиме хоста — где
        слушает его программа, в режиме контейнера — адрес его сервера в VPN (его порт 53 страж входа ведёт к программе в
        маршрутизаторе; часть 2б, С11)."""
        for d in self.dns_states.values():
            if d.get("state") == "on" and proto in (d.get("protos") or [FIRST]):
                return d.get("addr") or d.get("listen")
        return None

    def dns_view(self, proto: str | None = None) -> dict | None:
        """Для интерфейса: состояние и счётчики DNS на сервере. proto — программы этого протокола (вкладка «Сервер»:
        у каждого протокола своя, со своей красной строкой «не отвечают напрямую»; None — его «DNS на сервере» выключен).
        Без proto — сводка для бота (этап 3.2 покажет по протоколам): состояние и адрес первой программы, счётчики —
        сумма, «не отвечают» — у любой; by_proto — то же, что dns_view(протокол), у каждого."""
        if not self.dns_states:
            return None
        views = {n: self._dns_view_of(n, st) for n, st in self.dns_states.items()}
        by_proto = {p: x for x in views.values() for p in x.get("protos") or [FIRST]}
        if proto is not None:
            x = by_proto.get(proto)
            return {k: v for k, v in x.items() if k != "protos"} if x else None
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
        v["by_proto"] = {p: {k: val for k, val in x.items() if k != "protos"} for p, x in by_proto.items()}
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
                    # (последняя проверка пути — неудачная, за 15 минут); пути — по метке (str), у адреса системы — "0"
                    paths = {"0": (s.get("direct_ok_at"), s.get("direct_fail_at")), **(s.get("addr_direct") or {})}
                    if any(_down(o, f) for o, f in paths.values()):
                        v["direct_down"] = True
                    last = self._dns_last(s.get("last"))
                    if last:
                        v["dns_last"] = last
            except (OSError, ValueError, TypeError):
                pass
        return v

    def _dns_last(self, raw) -> list[dict]:
        """Серверы DNS в конце очереди своего пути (вариант В, этап 2.3, часть 2д: не ответил имени, потом своей
        проверке; раньше него отвечает следующий) — для строки на «Сервере», одна на сервер: {"own": свой DNS правила?,
        "server": сервер или запись как вписана (без адреса, который дописала панель), "paths": [{"via": "direct"} |
        {"via": "addr", "ip"} | {"via": "exit", "name"}], у своего DNS ещё "rules": [{"lists", "comment", "outbound",
        "client"?}] — правила с этой записью}. raw — из файла счётчиков dnsproxy.py: [[своя?, сервер, метка, с какого
        времени], …]; там меньше DNS_LAST_SHOW — ещё нет (на «мигающем» пути не мигать); путь, которого больше нет
        (выход удалён), — нет."""
        if not raw or not isinstance(raw, list):
            return []
        st = self.store.snapshot()
        exits = {nftgen.mark_for(u["num"]): u.get("name") or "" for u in st.get("upstreams") or () if "num" in u}
        addrs = {nftgen.addr_mark(k): x.get("ip") for k, x in (getattr(self, "_addr_live", None) or {}).items()}

        def path(m: int) -> dict | None:
            if not m:
                return {"via": "direct"}
            if m in addrs:
                return {"via": "addr", "ip": addrs[m]}
            if m in exits:
                return {"via": "exit", "name": exits[m]}
            return None

        def rules_with(entry: str) -> list[dict]:
            names = {c["public_key"]: c.get("name") or c.get("ip") or "" for c in getattr(self, "clients", None) or ()}
            found = [(None, r) for r in (st.get("routing") or {}).get("rules") or ()]
            for pk, cp in (st.get("clients") or {}).items():
                if cp.get("rules_mode") == "custom":
                    found += [(pk, r) for r in cp.get("rules") or ()]
            out = []
            for pk, r in found:
                if r.get("enabled", True) and entry in [str(e).split("#", 1)[0] for e in r.get("dns") or ()]:
                    one = {"lists": list(r.get("lists") or ()), "comment": r.get("comment") or "",
                           "outbound": r.get("outbound") or ""}
                    if pk:
                        one["client"] = names.get(pk) or pk[:8]
                    out.append(one)
            return out
        now, groups = time.time(), {}
        for x in raw:
            try:
                own, entry, mark, since = bool(x[0]), str(x[1]), int(x[2]), float(x[3])
            except (TypeError, ValueError, IndexError):
                continue
            p = path(mark)
            if p is None or now - since < DNS_LAST_SHOW:
                continue
            shown = entry.split("#", 1)[0] if own else entry
            g = groups.get((own, shown))
            if g is None:
                g = groups[(own, shown)] = {"own": own, "server": shown, "paths": []}
                if own:
                    g["rules"] = rules_with(shown)
            if p not in g["paths"]:
                g["paths"].append(p)
        return list(groups.values())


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
