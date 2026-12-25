"""Часть класса Engine: свои порты дополнительных входящих адресов (#58; этап 4 выпуска 1.27.0) — таблица хоста inet awgr_in (app/inaddr.py:
что в ней и почему так). Каждый проход: куда ведёт порт — по тому, что есть сейчас (адрес входа меняется с перезапуском Docker, главный адрес
сервера — с DHCP и переездом), стоит ли таблица — по самому ядру."""
from __future__ import annotations

import json
import subprocess
import time

from .. import config, inaddr, protos, revexit, srcaddr, system, wginput
from ..i18n import Msg, msg_of
from .common import log

FACTS_AGE = 20          # с: адреса и дорога по умолчанию — от потока адресов (addrs.ADDR_TICK), старше — спросить самому
ENGINE_AGE = 60         # с: движок сервера WireGuard на хосте — спрашивать не чаще


class InPortsMixin:
    # ------------------------------------------------------------------ для проверок и браузера
    def in_ports_known(self, st: dict) -> None:
        """Свои порты адресов — в общую проверку портов (wginput.OWN_PORTS): каждым проходом и сразу после сохранения."""
        wginput.OWN_PORTS = inaddr.taken(st)

    def in_ports_view(self, st: dict) -> dict:
        """{адрес: {"awg": порт, "wg": порт, "relay": true, "err": {протокол: почему порт не открыт}}} — только адреса с записью."""
        errs = getattr(self, "_in_err", None) or {}
        out = {}
        for h in inaddr.recs(st):
            x = {p: n for p in protos.CONFIGS if h in inaddr.listed(st, p) and (n := inaddr.port(st, h, p))}
            away = inaddr.relay(st, h)
            bad = {} if away else {p: errs[h, p] for p in x if (h, p) in errs}
            out[h] = {**x, **({"relay": True} if away else {}), **({"err": bad} if bad else {})}
        return out

    def addrs_on(self) -> dict[str, dict]:
        """Адреса IPv4, которые стоят на сервере сейчас (и поставленные панелью), — для проверки «занят ли порт»."""
        return self._host_v4()

    def addr_here(self, host: str) -> bool:
        """Адрес стоит на этом сервере и без панели — или это внешний адрес самого сервера (облако): «другим сервером» он не бывает."""
        return host in self._host_v4() and host not in self._addr_rec()["ours"] or bool((self.addr_rt().get(host) or {}).get("face"))

    def vpn_addrs(self) -> set[str]:
        """Адреса самого сервера в VPN и на кабеле SOCKS5 (режим хоста): их порты слушает панель, и извне к ним не приходят."""
        t = self.target
        mine = set(system.client_ifaces(t)) if getattr(t, "kind", None) == "host" else set()
        return {ip for ip, x in self._host_v4().items() if x.get("dev") in mine}

    # ------------------------------------------------------------------ что сейчас
    def _net_facts(self, fresh: bool) -> tuple[dict, dict]:
        """(дорога по умолчанию, адреса сервера). fresh — порты вести нужно: по факту этим проходом; иначе — от потока адресов."""
        got = getattr(self, "_net_now", None)
        if not fresh and got and time.time() - got[2] < FACTS_AGE:
            return got[:2]
        return self._wan(), self._host_v4()

    def _wg_go(self, srv) -> bool:
        """Сервер WireGuard на хосте работает на amneziawg-go (ядро без WireGuard)?"""
        key, at, got = getattr(self, "_wg_link", ("", 0.0, None))
        if key != srv.key or got is None or time.time() - at >= ENGINE_AGE:
            got = self.link_engine("wg")
            self._wg_link = (srv.key, time.time(), got)
        return got == "go"

    def _in_servers(self, t: system.Target) -> dict[str, dict | None]:
        """Работающие серверы VPN: {протокол: {"port", "go", "ip"}}; ip — адрес входа на его дороге по умолчанию (режим контейнера). None — не
        прочитался: что для него стоит, пусть стоит. Выключенного и лежащего нет — вести некуда."""
        out: dict[str, dict | None] = {}
        for p in protos.CONFIGS:
            srv = system.server_of(t, p)
            if srv is None or isinstance(srv, system.AwgOff):
                continue
            port = self.srv.server_port(p, srv)
            if not port:
                out[p] = None
            elif t.kind == "host":
                out[p] = {"port": port, "go": self.server_engine == "go" if p == "awg" else self._wg_go(srv), "ip": None}
            else:
                try:
                    r = srv.ns(["ip", "-j", "-4", "route", "get", "1.1.1.1"], check=False, timeout=10)
                    ip = srcaddr.ipv4((json.loads(r.stdout or "[]") or [{}])[0].get("prefsrc"))
                except (OSError, ValueError, AttributeError, TypeError, IndexError, subprocess.TimeoutExpired, system.SysError):
                    ip = None
                out[p] = {"port": port, "go": False, "ip": ip} if ip else None
        return out

    # ------------------------------------------------------------------ проход
    def _sync_in(self, t: system.Target, st: dict) -> None:
        """Таблица своих портов — по факту. Нечего вести — её нет."""
        self.in_ports_known(st)
        if config.DRY_RUN or t.kind not in ("router", "host"):
            self.in_server_ports = {p: n for p in protos.CONFIGS if (n := self.srv.server_port(p))}
            return
        servers = self._in_servers(t)
        # порт сервера — подпись «пусто» у поля порта: и выключенного (с диска)
        self.in_server_ports = {p: n for p in protos.CONFIGS if (n := (servers.get(p) or {}).get("port") or self.srv.server_port(p))}
        own = inaddr.own_ports(st)
        rev = {p: uid for p, uid in revexit.ports(st, self.parsed).items() if p not in system.AWG_RESERVED and self._exit_waits(st, uid)}
        go = any(s and s["go"] for s in servers.values())
        if not (own or rev or go):
            self._in_off(st, {})
            return
        wan, host = self._net_facts(bool(own))
        dev, main = wan.get("dev"), wan.get("src")
        if not dev or not main:
            return                      # дороги по умолчанию нет (сеть перезапускается): не знаем — пусть стоит, как стояло
        gated = system.gate_ports() if own and t.kind == "router" else set()
        busy = {p: "exit" for p in rev} | {n: "socks" for n in [self.srv._socks_port()] if n} | {s["port"]: p for p, s in servers.items() if s}
        want, errs, held = set(), {}, set()
        for h, n, p in own:
            s = servers.get(p)
            if p in servers and s is None:
                held.add(p)
                continue
            if s is None or n == s["port"] or s["port"] in gated:
                continue                # выключен; тот же порт — вести нечего; вход ещё без стража — порт закрыт
            if busy.get(n, p) != p or any((a, x) == (h, n) and q != p for a, x, q in own):
                errs[h, p] = Msg("srv.port_busy", port=n)       # порт сервера сменили мимо панели (копия, reconfigure): сервер важнее
                continue
            want.add(inaddr.Entry(p, h if self._in_named(h, host) else inaddr.ANY, n, s["port"], s["ip"] or "-"))
        # интерфейсы клиентов — только в режиме хоста: у маршрутизатора это его связь в своей сети, и зовут её часто так же, как интернет хоста
        # (eth0 или eth1 — как придётся): второй адрес пропадал, и сервер обратного выхода дозвониться на него не мог
        ours = system.client_ifaces(t) if t.kind == "host" else ()
        others = [ip for ip, x in host.items() if ip != main and (x.get("dev") == dev or not srcaddr.private(ip)) and x.get("dev") not in ours]
        if others:
            want |= {inaddr.Entry(inaddr.GO, "!" + main, s["port"], s["port"]) for s in servers.values() if s and s["go"]}
            want |= {inaddr.Entry(inaddr.EXIT, "!" + main, n, n) for n in rev}
        calls = {(n, a) for n, uid in rev.items() if (a := self._called_at(st, uid)) in others}
        if not want and not calls and not held:
            self._in_off(st, errs)
            return
        try:
            now = inaddr.listing()
            was = inaddr.parse(now)
            want |= {e for e in was if e.who in held}
            text = inaddr.table(want, dev, main, ours, calls)
            if (text, now) != getattr(self, "_in_put", None):
                inaddr.put(text)
                self._in_put = (text, inaddr.listing())
                self._in_moved(was, want, host)
                # с какого адреса стучится обратный выход — сменилось (или таблицы не было: туннели встают раньше неё)
                if knock := inaddr.called(now) ^ {(main, p, a) for p, a in calls}:
                    inaddr.flush_knocks({(m, p) for m, p, _ in knock})
        except system.SysError as e:
            log.warning("ports of incoming addresses: %s", e)       # ядро таблицу не взяло: прежняя, если была, стоит
            self._in_put = None
            errs |= {(h, p): msg_of(e) for h, _, p in own if servers.get(p)}
        except (OSError, subprocess.TimeoutExpired) as e:
            log.warning("ports of incoming addresses: %s", e)       # nft не ответил: что стоит, не знаем — следующий проход
            self._in_put = None
            return
        self._in_said(st, errs)

    def _exit_waits(self, st: dict, uid: str) -> bool:
        """Обратный выход включён, и его порт — его: туннель стоит или ещё не пробовал (как правило INPUT, _sync_rexit_fw)."""
        u = next((u for u in st["upstreams"] if u["id"] == uid), {})
        return bool(u.get("enabled", True)) and (uid in self.rt or uid not in self._up_fail)

    def _called_at(self, st: dict, uid: str) -> str | None:
        """Адрес, на который звонит сервер обратного выхода (IPv4): выбранный в окне выхода, без записи — «Адрес в конфигах» (он и назван там
        первым: api.exits._call). None — домен."""
        return srcaddr.ipv4(next((u.get("call") for u in st["upstreams"] if u["id"] == uid), None) or self.srv.client_host(st))

    def _in_named(self, h: str, host: dict) -> bool:
        """Правило — на сам адрес; иначе — на любой адрес этого сервера: домен, внешний адрес облака (в системе у сервера другой) и адрес, который
        отвечает, но в системе его нет, а «пересылкой» человек его не назвал (второй внешний адрес облака)."""
        if inaddr.family(h) != 4:
            return False
        x = self.addr_rt().get(h) or {}
        return h in host or not (x.get("face") or getattr(x.get("error"), "key", None) == "addr.taken")

    def _in_moved(self, was: set, now: set, host: dict) -> None:
        """Правила сменились: записи соединений этих пар «адрес, порт» — прочь (NAT ядро решает один раз на соединение), ворота — на нынешние."""
        gone = was ^ now
        if gone:
            n = inaddr.flush(gone, list(host))
            log.info("ports of incoming addresses: %s; %s old connection records removed",
                     ", ".join(f"{e.addr}:{e.port} → {e.dest if e.dest != '-' else ''}:{e.to} ({e.who})" for e in sorted(now)) or "none", n)
            if {e for e in gone if e.who in protos.CONFIGS}:
                system.gate_follow()

    def _in_off(self, st: dict, errs: dict) -> None:
        """Вести нечего: таблицы нет. С запуска — один взгляд (осталась от прежнего запуска), дальше — только после своей."""
        self._in_said(st, errs)
        if getattr(self, "_in_put", None) == ("", ""):
            return
        try:
            if {e for e in inaddr.take_off() if e.who in protos.CONFIGS}:
                system.gate_follow()
            self._in_put = ("", "")
        except (system.SysError, OSError, subprocess.TimeoutExpired) as e:
            log.warning("ports of incoming addresses: %s", e)

    def _in_said(self, st: dict, errs: dict) -> None:
        """Порт не открылся — событие один раз, пока не откроется (Р38: у поля и на карточке — красная строка всё время)."""
        old, self._in_err = getattr(self, "_in_err", None) or {}, errs
        for h, p in sorted(set(errs) - set(old)):
            self.event("error", Msg("ev.in_port", addr=h, port=inaddr.port(st, h, p), error=errs[h, p]))
