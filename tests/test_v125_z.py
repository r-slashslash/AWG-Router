"""1.25.0, исправления по проверке З (утечки мимо выхода, установка, обновление, откат): каждый тест падает без своего
исправления. З1 — tests/test_v125_fix.py (HungExitTest), З3 — там же (PerfFixTest.test_hold_rules_not_from_the_pass).
python3 -m unittest tests.test_v125_z"""
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import config, dnsproxy, nftgen  # noqa: E402

WEB = ("\t\ttcp dport { 80, 443 } goto o_block", "\t\tudp dport 443 goto o_block")


def _chain(txt: str, name: str) -> str:
    start = txt.index(f"\tchain {name} {{")
    return txt[start:txt.index("\n\t}", start) + 3]


def _gen(sniff=None, **kw) -> str:
    """Общая политика с правилом по доменам через выход 1 («По умолчанию» — напрямую) и клиент .3 без правил по
    доменам (свои правила по адресам)."""
    gp = {"rules": [(["ru"], 1)], "default": "direct", "domain": [(["yt"], 1)]}
    cps = {"10.8.1.3": {"rules": [(["ru"], "direct")], "default": 1}}
    return nftgen.generate("awg0", {"ru": ["5.3.0.0/16"]}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                           gp, cps, sniff, **kw)


class WebBlockRulesetTest(unittest.TestCase):
    """З2: пока посредника нет, потому что нет панели (правила до туннелей, «до панели», остановка), TCP 80/443 и QUIC
    клиентов с правилами по доменам — в блок; раньше сайты из правила шли по правилам по адресам и «По умолчанию»
    (с «Напрямую» — с адреса сервера)."""

    def test_domain_clients_blocked_others_as_before(self):
        txt = _gen(sni_wait=True)
        pol = _chain(txt, "p_global")
        first = pol.split("\n")[1:3]
        self.assertEqual(first, list(WEB))                       # раньше правил по адресам и «По умолчанию»
        self.assertIn("ip daddr @l_ru goto o_u1", pol)           # остальной трафик — как раньше
        self.assertIn("goto o_direct", pol)
        other = _chain(txt, "p_1")                                # клиент без правил по доменам
        for line in WEB:
            self.assertNotIn(line, other)
        # o_block — метка блока, отказ в c_forward: клиент сразу получает ошибку, а не ждёт
        self.assertIn(f"meta mark {config.MARK_BLOCK:#x} reject with icmp type admin-prohibited", _chain(txt, "c_forward"))

    def test_dom_filter_does_not_narrow_it(self):
        """С «фильтром по DNS» набор адресов в новой таблице пуст: перехват — всех 80/443, а не только @dom4."""
        txt = _gen(sni_wait=True, dom_filter=True)
        pol = _chain(txt, "p_global")
        for line in WEB:
            self.assertIn(line, pol)
        self.assertNotIn(nftgen.DOM_MATCH, pol)

    def test_strict_still_blocks_everything(self):
        pol = _chain(_gen(sni_wait=True, strict=True), "p_global")
        self.assertEqual(pol, "\tchain p_global {\n\t\tgoto o_block\n\t}")

    def test_with_the_handler_or_a_crashed_one_unchanged(self):
        """Посредник работает — как раньше (перенаправление); посредник упал при работающей панели (sni_wait нет) — как
        раньше (правила по доменам не действуют, работают правила по адресам)."""
        on = _chain(_gen(sniff=10443, sni_wait=True), "p_global")
        self.assertIn("ct state new meta mark set", on)
        self.assertNotIn(WEB[0], on)                     # блок QUIC с посредником был и раньше (без очереди)
        crashed = _chain(_gen(), "p_global")
        for line in WEB:
            self.assertNotIn(line, crashed)

    def test_pointless_domain_rule_no_block(self):
        """Правило по доменам, которое ничего не меняет (его нет в политике — «Применить для …» на новой установке), не
        закрывает 80/443."""
        gp = {"rules": [], "default": "direct", "domain": []}
        txt = nftgen.generate("awg0", {}, [], gp, {}, None, sni_wait=True)
        for line in WEB:
            self.assertNotIn(line, txt)

    @unittest.skipUnless(shutil.which("nft") and os.geteuid() == 0, "nft -c — только от root")
    def test_kernel_accepts(self):
        for kw in ({}, {"dom_filter": True}, {"labels": True}):
            p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=_gen(sni_wait=True, **kw),
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


def _domain_rule(st: dict, fallback: str = "block") -> None:
    st["lists"].append({"id": "dz2", "kind": "domains", "name": "d", "source": ""})
    st["upstreams"][0]["fallback"] = fallback
    st["routing"].update(default="direct", rules=[
        {"id": "rz2", "lists": ["dz2"], "outbound": "up:u1", "enabled": True, "comment": ""}])


class WebBlockPlacesTest(unittest.TestCase):
    """З2 в движке: правила до туннелей (_hold_rules), файл «до панели» (_save_hold) и остановка панели (shutdown)
    закрывают 80/443 клиентов с правилами по доменам; обычное применение с посредником и с упавшим посредником — как
    раньше."""

    def setUp(self):
        from tests import test_v121f
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e, self.t = self.o.e, self.o.t
        self.e.store.mutate(_domain_rule)
        self.texts = []
        ns = self.o.ns

        def keep(cmd, **kw):
            if cmd[:2] == ["nft", "-f"] and cmd[2].endswith("ruleset.nft"):
                with open(cmd[2]) as f:
                    self.texts.append(f.read())
            return ns(cmd, **kw)
        self.t.ns.side_effect = keep

    def blocked(self, txt: str) -> bool:
        pol = _chain(txt, "p_global")
        return all(line in pol for line in WEB)

    def test_rules_before_tunnels(self):
        """Первый проход новой цели (запуск панели, перезапуск сервера, перезагрузка): правила до туннелей — с блоком;
        в конце прохода, с посредником, — перенаправление в него."""
        with mock.patch.object(self.e, "_sync_sni", return_value=10443):
            self.o.reconcile(self.t)
        self.assertGreaterEqual(len(self.texts), 2)
        self.assertTrue(self.blocked(self.texts[0]))
        self.assertFalse(self.blocked(self.texts[-1]))
        self.assertIn("ct state new meta mark set", _chain(self.texts[-1], "p_global"))

    def test_crashed_handler_in_a_running_panel_unchanged(self):
        """Посредник упал при работающей панели — правила по доменам не действуют, как раньше (поведение не менялось)."""
        with mock.patch.object(self.e, "_sync_sni", return_value=None):
            self.o.reconcile(self.t)
        self.assertFalse(self.blocked(self.texts[-1]))

    def test_server_without_its_tunnel_address(self):
        """Независимая проверка исправлений З, место Б: у интерфейса сервера ещё нет адреса (сервер поднимается после
        перезапуска, смены порта, обновления своего контейнера) — посредник не упал, ему негде слушать: правила конца
        прохода — с блоком 80/443, иначе интерфейс поднимался бы с правилами без блока до следующего прохода."""
        self.e.tunnel_addr = lambda tg: None
        self.o.reconcile(self.t)                    # настоящий _sync_sni
        self.assertTrue(self.blocked(self.texts[-1]))
        self.assertEqual(getattr(self.e.sni_state.get("error"), "key", None), "sni.no_addr")

    def test_no_address_dns_still_caught(self):
        """Б-DNS (независимая проверка исправлений З): адреса у интерфейса ещё нет — перехват DNS берёт адрес из Address
        конфига сервера; раньше его не было ни в правилах до туннелей, ни в конце прохода, и до следующего прохода DNS
        клиентов шёл мимо выхода."""
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        self.e.tunnel_addr = lambda tg: None
        conf = "[Interface]\nPrivateKey = x\nAddress = 10.8.1.0/24\nListenPort = 51820\n"
        self.t.read_file.side_effect = lambda p: conf if p == self.t.conf_path else "HOLD=awgr-hold"
        self.o.reconcile(self.t)
        self.assertGreaterEqual(len(self.texts), 2)
        for txt in (self.texts[0], self.texts[-1]):
            self.assertIn("dnat to 10.8.1.0:53", txt)

    def test_no_address_on_the_same_target_resets_the_pause(self):
        """Адрес пропал у той же цели (служба на хосте перезапускается): посредник и DNS остановили сами — когда адрес
        появится, они запускаются сразу; с паузой «после падения» правила по доменам до минуты не действовали бы."""
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        self.o.reconcile(self.t)
        self.e.tunnel_addr = lambda tg: None
        self.e._sni_retry = self.e._dns_retry = time.time() - 5        # оба запускали 5 с назад
        self.o.reconcile(self.t)                                        # та же цель, адреса нет
        self.assertEqual((self.e._sni_retry, self.e._dns_retry), (0.0, {}))      # у DNS — по программе (этап 2.3, 1в)

    def test_crash_after_a_no_address_pass_is_blocked(self):
        """После прохода без адреса посредник не запустился (упал при запуске) — с 1.26.0 (Л1.09) тоже блок 80/443: не
        запустившийся посредник — не «упал работающим» (до 1.26.0 здесь был «без блока, как раньше»)."""
        self.e.tunnel_addr = lambda tg: None
        self.o.reconcile(self.t)
        self.assertTrue(self.blocked(self.texts[-1]))
        self.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        self.texts.clear()
        from app.engine import sni as sni_mod
        dead = mock.Mock(pid=4321, poll=lambda: 1)
        with mock.patch.object(sni_mod.subprocess, "Popen", return_value=dead), mock.patch.object(sni_mod, "_trim_log"):
            self.o.reconcile(self.t)
        self.assertTrue(self.blocked(self.e.ruleset))                  # применённые правила
        self.assertEqual(getattr(self.e.sni_state.get("error"), "key", None), "sni.start_failed")

    def test_hold_file(self):
        with mock.patch.object(self.e, "_sync_sni", return_value=10443):
            self.o.reconcile(self.t)
        texts = [c.args[1] for c in self.t.write_file.call_args_list if c.args[0].endswith("awgr-hold-awg0.nft")]
        self.assertTrue(texts)
        self.assertTrue(self.blocked(texts[-1]))

    def test_hold_file_with_dns_filter(self):
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=True, dom_filter=True))
        self.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        with mock.patch.object(self.e, "_sync_sni", return_value=10443), mock.patch.object(self.e, "_sync_dns"):
            self.o.reconcile(self.t)
        texts = [c.args[1] for c in self.t.write_file.call_args_list if c.args[0].endswith("awgr-hold-awg0.nft")]
        self.assertTrue(self.blocked(texts[-1]))
        self.assertNotIn(nftgen.DOM_MATCH, _chain(texts[-1], "p_global"))

    def shutdown(self, sni):
        with mock.patch.object(self.e, "_sync_sni", return_value=10443):
            self.o.reconcile(self.t)
        self.texts.clear()
        self.e.sni = sni
        self.e.traffic = mock.Mock()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(self.e, "_stop_sni") as stop:
            self.e.shutdown()
        return stop

    def test_shutdown(self):
        stop = self.shutdown(mock.Mock())
        stop.assert_called_once()
        self.assertEqual(len(self.texts), 1)
        self.assertTrue(self.blocked(self.texts[0]))

    def test_shutdown_rules_go_first(self):
        """Правила без посредника — до остановки посредника и DNS (каждая до 5 с): Docker ждёт панель 10 с, и правила,
        записанные последними, могли не успеть."""
        order = []
        self.e.target = self.t
        self.t.ns.side_effect = lambda cmd, **kw: (order.append("rules") if cmd[:2] == ["nft", "-f"] else None,
                                                   subprocess.CompletedProcess(cmd, 0, "", ""))[1]
        self.e.sni = mock.Mock()
        self.e.traffic = mock.Mock()
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(self.e, "_stop_sni", side_effect=lambda: order.append("sni")), \
                mock.patch.object(self.e, "_stop_dns", side_effect=lambda: order.append("dns")), \
                mock.patch.object(self.e, "_policies", return_value=({"rules": [], "default": "direct",
                                                                       "domain": [(["dz2"], 1)]}, {})):
            self.e.clients = []
            self.e.shutdown()
        self.assertEqual(order, ["rules", "sni", "dns"])

    def test_shutdown_after_the_handler_died(self):
        """Посредник упал до остановки (применённые правила без него): при остановке панели — тоже блок, а не правила по
        доменам, которые не действуют всё время, пока панели нет."""
        self.shutdown(None)
        self.assertEqual(len(self.texts), 1)
        self.assertTrue(self.blocked(self.texts[0]))

    def test_shutdown_restore_no_rules(self):
        """«Когда панель останавливают → Вернуть всё напрямую» — как раньше: правил нет."""
        self.e.store.mutate(lambda st: st["settings"].update(on_stop="restore"))
        with mock.patch.object(self.e, "teardown") as td:
            self.shutdown(mock.Mock())
        td.assert_called_once()
        self.assertEqual(self.texts, [])

    def test_shutdown_without_domain_rules_unchanged(self):
        self.e.store.mutate(lambda st: st["routing"].update(rules=[]))
        self.shutdown(None)
        self.assertEqual(self.texts, [])


SITE = "198.51.100.10"


def _read(path: str) -> str:
    with open(path) as f:
        return f.read()


def _write(path: str, text: str) -> None:
    with open(path, "w") as f:
        f.write(text)


def _dns_cfg(d: str, port: int = 5353, set_on: bool = True) -> str:
    cfg = {"listen": "127.0.0.1", "port": port, "clients": "127.0.0.0/8", "upstreams": ["127.0.0.1"],
           "upstream_port": 9, "default": {"mark": 0, "tcp": False}, "routes": {},
           "stats": os.path.join(d, "stats.json"), "set_file": os.path.join(d, "dns-set.json"),
           "dom": {"lists": {}, "policies": {}, "clients": {}, "set": ["awgr", "dom4"] if set_on else None}}
    p = os.path.join(d, "dns.json")
    with open(p, "w") as f:
        json.dump(cfg, f)
    return p


class FreshTargetStartsHandlersTest(unittest.TestCase):
    """Проверка З, место рядом с З2: перезапуск сервера (новая цель) в первую минуту после запуска посредника. Панель
    сама останавливает посредник и DNS на сервере, а пауза «после падения» (60 с) не пускала их снова: до минуты правила
    по доменам не действовали (сайты из них — по правилам по адресам, с «Напрямую» — с адреса сервера), DNS не отвечал.
    Теперь на новой цели оба запускаются в том же проходе."""

    def test_server_restart_soon_after_a_start(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        e = o.e
        e.store.mutate(_domain_rule)
        e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        e._sni_retry = e._dns_retry = time.time() - 20          # посредник и DNS запустили 20 с назад
        started = []

        def popen(cmd, **kw):
            started.append(os.path.basename(cmd[-2]))
            return mock.Mock(pid=4321, poll=lambda: None)
        texts = []
        ns = o.ns

        def keep(cmd, **kw):
            if cmd[:2] == ["nft", "-f"] and cmd[2].endswith("ruleset.nft"):
                texts.append(_read(cmd[2]))
            return ns(cmd, **kw)
        o.t.ns.side_effect = keep
        from app.engine import dns as dns_mod, sni as sni_mod
        with mock.patch.object(sni_mod.subprocess, "Popen", side_effect=popen), \
                mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(sni_mod, "_trim_log"):
            o.reconcile(o.t)                                   # новая цель: контейнер сервера перезапустился
        self.assertIn("sniproxy.py", started)
        self.assertIn("dnsproxy.py", started)
        self.assertEqual(json.loads(_read(dns_mod.DNS_CONF))["set_file"], dns_mod.DNS_SET_FILE)   # З8: панель передаёт файл
        self.assertIn("ct state new meta mark set", _chain(texts[-1], "p_global"))     # правила по доменам действуют


class SetFileTest(unittest.TestCase):
    """З8: с «фильтром по DNS» живые адреса набора переживают перезапуск, обновление и перезагрузку: новый процесс
    dnsproxy.py берёт их из файла в папке данных и возвращает в набор первым resync. Раньше набор после перезапуска был
    пуст, и устройства, которые ходят по адресу из своего кэша (до SET_MIN), шли мимо обработчика — с «Напрямую» с
    адреса сервера."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.conf = _dns_cfg(self.d)

    def written(self, p) -> list:
        got = []
        with mock.patch.object(dnsproxy.Proxy, "_nft_add", side_effect=lambda tb, nm, items: got.extend(items)):
            async def go():
                p.resync()
                fut = getattr(p, "_flushing", None)
                if fut is not None:
                    await fut
            import asyncio
            asyncio.run(go())
        return got

    def test_restart_keeps_live_addresses(self):
        a = dnsproxy.Proxy(self.conf)
        a.live = {SITE: time.time() + 1700, "203.0.113.5": time.time() + 3}      # второй почти истёк
        a.stats["set_added"] = 2
        a.save_set(now=True)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.d, "dns-set.json")).st_mode), 0o600)
        b = dnsproxy.Proxy(self.conf)                                   # новый процесс после перезапуска
        self.assertEqual(list(b.live), [SITE])
        got = dict(self.written(b))
        self.assertEqual(list(got), [SITE])
        self.assertTrue(1690 <= got[SITE] <= 1700, got)                 # оставшийся срок, а не новый SET_MIN

    def test_only_real_addresses_of_the_same_set(self):
        now = time.time()
        with open(os.path.join(self.d, "dns-set.json"), "w") as f:
            json.dump({"set": ["awgr", "dom4"], "live": {SITE: now + 600, "1.2.3.4 } ; flush ruleset ; add": now + 600,
                                                         "999.1.1.1": now + 600, "198.51.100.11": "x",
                                                         "198.51.100.12": now - 10}}, f)
        self.assertEqual(list(dnsproxy.Proxy(self.conf).live), [SITE])
        with open(os.path.join(self.d, "dns-set.json"), "w") as f:
            json.dump({"set": ["awgr", "other"], "live": {SITE: now + 600}}, f)
        self.assertEqual(dnsproxy.Proxy(self.conf).live, {})
        # тот же набор из таблицы панели 1.25 — после обновления на 1.26.0 (своя таблица, Л8.09) адреса возвращаются
        with open(os.path.join(self.d, "dns-set.json"), "w") as f:
            json.dump({"set": ["awgr_old", "dom4"], "live": {SITE: now + 600}}, f)
        self.assertEqual(list(dnsproxy.Proxy(self.conf).live), [SITE])
        with open(os.path.join(self.d, "dns-set.json"), "w") as f:
            f.write("{broken")
        self.assertEqual(dnsproxy.Proxy(self.conf).live, {})

    def test_restored_timeout_capped(self):
        now = time.time()
        _write(os.path.join(self.d, "dns-set.json"), json.dumps({"set": ["awgr", "dom4"], "live": {SITE: now + 10 ** 7}}))
        b = dnsproxy.Proxy(self.conf)
        self.assertLessEqual(b.live[SITE], now + dnsproxy.SET_MAX + 5)

    def test_filter_off_forgets(self):
        """Фильтр выключили — в файле адресов нет: при следующем включении старые не вернутся."""
        a = dnsproxy.Proxy(self.conf)
        a.live = {SITE: time.time() + 1700}
        a.stats["set_added"] = 1
        a.save_set(now=True)
        _dns_cfg(self.d, set_on=False)
        a.load()
        a.save_set(now=True)
        _dns_cfg(self.d)
        self.assertEqual(dnsproxy.Proxy(self.conf).live, {})

    def test_saved_once_a_minute_when_changed(self):
        a = dnsproxy.Proxy(self.conf)
        path = os.path.join(self.d, "dns-set.json")
        a.live = {SITE: time.time() + 1700}
        a.stats["set_added"] = 1
        with mock.patch.object(dnsproxy, "SET_SAVE_EVERY", 0):
            import asyncio

            async def go():
                a.save_set()
                await asyncio.sleep(0.2)
            asyncio.run(go())
        self.assertIn(SITE, json.loads(_read(path))["live"])
        os.unlink(path)
        a.save_set()                            # ничего не изменилось — раз в минуту файл не пишется
        self.assertFalse(os.path.exists(path))
        a.save_set(now=True)                    # а при остановке — всегда: его время читает следующий запуск (Л2.10)
        self.assertIn(SITE, json.loads(_read(path))["live"])

    def test_engine_passes_the_file_in_the_data_folder(self):
        from app.engine import dns
        self.assertEqual(os.path.dirname(dns.DNS_SET_FILE), config.DATA_DIR)

    def test_dns_off_drops_the_file(self):
        """DNS на сервере выключили — файла с адресами сайтов из правил на диске не остаётся."""
        from app.engine import Engine, dns
        e = Engine.__new__(Engine)
        e.dns, e.dns_state = None, None
        _write(dns.DNS_SET_FILE, "{}")
        with mock.patch.object(config, "DRY_RUN", False):
            e._sync_dns(mock.Mock(), {"settings": {"panel_dns": False}})
        self.assertFalse(os.path.exists(dns.DNS_SET_FILE))


class SetFileProcessTest(unittest.TestCase):
    """З8 настоящим процессом: SIGUSR1, пришедший, пока dnsproxy.py загружается, его не завершает (раньше — сигнал по
    умолчанию убивал процесс); адреса прошлого запуска уходят в nft при запуске; при остановке (SIGTERM) записываются."""

    def test_process(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        from tests.test_v115 import free_port
        port = free_port()
        real = _dns_cfg(d, port)
        text = _read(real)
        with open(os.path.join(d, "dns-set.json"), "w") as f:
            json.dump({"set": ["awgr", "dom4"], "live": {SITE: time.time() + 900}}, f)
        bindir = os.path.join(d, "bin")
        os.mkdir(bindir)
        log = os.path.join(d, "nft.log")
        with open(os.path.join(bindir, "nft"), "w") as f:     # подделка nft: пишет, что ей прислали
            f.write(f"#!/bin/sh\ncat >> {log}\n")
        os.chmod(os.path.join(bindir, "nft"), 0o755)
        fifo = os.path.join(d, "dns.fifo")
        os.mkfifo(fifo)
        env = {**os.environ, "PATH": bindir + os.pathsep + os.environ.get("PATH", "")}
        proc = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "app", "dnsproxy.py"), fifo], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        self.addCleanup(lambda: proc.stdout.close())
        time.sleep(1.0)                 # модули загружены, Proxy ждёт настройки (open() на FIFO)
        self.assertIsNone(proc.poll())
        proc.send_signal(signal.SIGUSR1)
        time.sleep(0.3)
        self.assertIsNone(proc.poll(), "SIGUSR1 до цикла событий завершил процесс")
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        self.assertIsNone(proc.poll(), "SIGHUP до цикла событий завершил процесс")
        # после раннего SIGHUP настройки читаются снова (load) — уже из обычного файла на месте FIFO, с другим файлом
        # счётчиков: по нему видно, что load был
        cfg2 = json.loads(text)
        cfg2["stats"] = os.path.join(d, "stats2.json")
        _write(real, json.dumps(cfg2))
        w = threading.Thread(target=lambda: (_write(fifo, text), os.replace(real, fifo)))
        w.start()
        w.join(5)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    break
            except OSError:
                time.sleep(0.1)
        for _ in range(50):
            if os.path.exists(log) and SITE in _read(log):
                break
            time.sleep(0.1)
        self.assertIn(f"add element ip awgr dom4 {{ {SITE} timeout", _read(log))
        for _ in range(50):
            if os.path.exists(os.path.join(d, "stats2.json")):
                break
            time.sleep(0.1)
        self.assertTrue(os.path.exists(os.path.join(d, "stats2.json")), "ранний SIGHUP не перечитал настройки")
        os.unlink(os.path.join(d, "dns-set.json"))
        # клиент держит соединение по TCP, ничего не спрашивая: выход ждал его закрытия до CLIENT_TCP_IDLE (10 с), панель
        # через 5 с убивала процесс, и адреса не записывались (независимая проверка исправлений З)
        idle = socket.create_connection(("127.0.0.1", port), 2)
        self.addCleanup(idle.close)
        time.sleep(0.3)
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(5)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertIn(SITE, json.loads(_read(os.path.join(d, "dns-set.json")))["live"])


class GatewayExactTest(unittest.TestCase):
    """З5: сеть дополнительного адреса сравнивается с маршрутом по умолчанию контейнера по шлюзу точно. Раньше —
    подстрокой: при своих пулах Docker меньше /24 шлюз сети адреса 172.80.0.1 «находился» в маршруте через 172.80.0.17,
    рабочая сеть отключалась, и «Напрямую — адрес» блокировался."""

    def run_pass(self, default_gw: str, addr_gw: str):
        from app import system
        from app.engine import Engine
        a = "198.51.100.7"
        e = Engine.__new__(Engine)
        e._addr_rt = {}
        e.addr_slots = lambda st: {a: 1}
        e._addr_rec = lambda: {"ever": [a], "slots": {a: 1}}
        t = mock.Mock(key="k", kind="container")
        t.name = "amnezia-awg2"

        def ns(cmd, **kw):
            if "route" in cmd:
                out = [{"dev": "eth0", "gateway": default_gw}]
            else:
                out = [{"ifname": "eth1", "addr_info": [{"local": "172.80.0.2"}]}]
            return subprocess.CompletedProcess(cmd, 0, json.dumps(out), "")
        t.ns.side_effect = ns
        dropped = []
        e._net_drop = lambda tg, name, connected: dropped.append(name)
        net = {"Name": "zz-awgr-out-1", "Options": {"com.docker.network.host_ipv4": a}}
        ct = {"NetworkSettings": {"Networks": {"zz-awgr-out-1": {"Gateway": addr_gw, "IPAddress": "172.80.0.2"}}}}
        with mock.patch.object(system, "docker_get", lambda p: [net] if p.startswith("/networks") else ct), \
                mock.patch.object(system, "docker_api", lambda *a, **k: {}), \
                mock.patch.object(config, "DRY_RUN", False), mock.patch("os.path.exists", lambda p: True):
            out = e._sync_addr_nets(t, {})
        return out, dropped

    def test_other_gateway_with_the_same_prefix_kept(self):
        out, dropped = self.run_pass("172.80.0.17", "172.80.0.1")
        self.assertEqual(dropped, [])
        self.assertEqual(out, {1: {"ip": "198.51.100.7", "dev": "eth1", "gw": "172.80.0.1"}})

    def test_same_gateway_dropped(self):
        out, dropped = self.run_pass("172.80.0.1", "172.80.0.1")
        self.assertEqual(dropped, ["zz-awgr-out-1"])
        self.assertEqual(out, {})


class CleanupImageTest(unittest.TestCase):
    """З9: уборка стенда (tests/e2e/cleanup.sh) зовёт `app.uninstall` через compose, только если образ панели есть: иначе
    compose собирал панель на месте (после `awg-router uninstall` с оставленным сервером образа нет)."""

    def test_compose_run_only_with_the_image(self):
        sh = _read(os.path.join(ROOT, "tests", "e2e", "cleanup.sh"))
        guard = sh.index("if docker image inspect awg-router:latest >/dev/null 2>&1; then")
        run = sh.index("docker compose run")
        self.assertLess(guard, run)
        self.assertNotIn("\nfi", sh[guard:run])
        self.assertEqual(sh.count("docker compose run"), 1)


class RollbackNoteTest(unittest.TestCase):
    """З6: `awg-router update` на ARM на выпуск старше 1.25.0 (откат) заранее говорит, что «новый контейнер AmneziaWG не
    поднялся … старый снова работает» — так и должно быть: у такого выпуска нет образа сервера для ARM. Версия — из
    скачанного кода (app/version.py), а не по ссылке."""

    def note(self, arch: str, version: str | None) -> str:
        import re
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, "code", "app"))
        if version:
            _write(os.path.join(d, "code", "app", "version.py"), f'"""Версия."""\nVERSION = "{version}"\n')
        os.makedirs(os.path.join(d, "bin"))
        _write(os.path.join(d, "bin", "uname"), f"#!/bin/sh\necho {arch}\n")
        os.chmod(os.path.join(d, "bin", "uname"), 0o755)
        fn = re.search(r"^rollback_note\(\) \{.*?^\}\n", _read(os.path.join(ROOT, "install.sh")), re.S | re.M).group(0)
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", f'{fn}rollback_note "{d}/code"'], capture_output=True,
                           text=True, env={**os.environ, "PATH": f"{d}/bin:{os.environ['PATH']}"})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_arm_rollback(self):
        self.assertIn("did not come up", self.note("aarch64", "1.24.0"))
        self.assertIn("AWG Router 1.9.2 has no", self.note("arm64", "1.9.2"))

    def test_no_note_otherwise(self):
        self.assertEqual(self.note("x86_64", "1.24.0"), "")
        for v in ("1.25.0", "1.25.1", "1.26.0", "2.0.0", None):
            self.assertEqual(self.note("aarch64", v), "", v)

    def test_called_on_update(self):
        sh = _read(os.path.join(ROOT, "install.sh"))
        self.assertIn('fetch_code "$_target" || exit 1\n    if [ "$_update" = 1 ]; then\n      rollback_note "$_target"', sh)


class DomWideTest(unittest.TestCase):
    """З10: с «фильтром по DNS» после включения фильтра и после новых правил по доменам — DOM_WIDE_SECS (полчаса)
    перехват всех 80/443 и QUIC их клиентов, как без фильтра: устройство, которое узнало адрес сайта раньше, ходит по
    нему из своего кэша, не спрашивая DNS, и адреса нет в наборе — сайт шёл мимо обработчика (с «Напрямую» — с адреса
    сервера). Окно — только по настройкам: перезапуск панели, правила «до панели» и состояние выходов его не открывают."""

    def setUp(self):
        from tests import test_v121f
        from app import domains
        from app.engine import routes
        self.routes, self.domains = routes, domains
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e, self.t = self.o.e, self.o.t
        self.e.store.mutate(_domain_rule)
        self.lid = "dz2"
        domains.save(self.lid, ["site.example"])
        self.addCleanup(domains.delete, self.lid)
        self.e.dns_state = {"state": "on"}
        self.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        self.now = time.time()

    def at(self, secs: float):
        return mock.patch.object(self.routes.time, "time", return_value=self.now + secs)

    def filter_on(self, on: bool = True):
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=True, dom_filter=on))

    def narrow(self, secs: float = 0.0, e=None) -> bool:
        """Перехват только адресов из набора (фильтр действует); False — перехват всех 80/443 клиента."""
        e = e or self.e
        with self.at(secs):
            txt = e.build_ruleset(self.t, e.store.snapshot(), 10443)
        pol = _chain(txt, "p_global")
        self.assertIn("10443", txt)                     # посредник есть: правила по доменам действуют
        self.assertNotIn(WEB[0], pol)                  # не блок З2
        return nftgen.DOM_MATCH in pol                  # строка политики, а не страховка c_forward

    def restart(self, at: float = 0.0, set_file: bool = True):
        """Новый процесс панели с тем же состоянием. set_file — dnsproxy.py прошлого процесса при остановке записал файл
        адресов набора (время at от начала теста): обычный перезапуск (без него — откат и обратно, Л2.10)."""
        from app import engine
        from app.engine import dns
        if set_file:
            with open(dns.DNS_SET_FILE, "w") as f:
                f.write('{"set": null, "live": {}}')
            os.utime(dns.DNS_SET_FILE, (self.now + at, self.now + at))
            self.addCleanup(lambda: os.path.exists(dns.DNS_SET_FILE) and os.unlink(dns.DNS_SET_FILE))
        e = engine.Engine(self.e.store)
        e.dns_state = {"state": "on"}
        e.tunnel_addr = self.e.tunnel_addr
        return e

    def steady(self):
        """Фильтр давно включён, правила давно те же."""
        self.filter_on()
        self.narrow()
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 1))

    def test_turning_the_filter_on(self):
        self.narrow()                                   # фильтр выключен: перехват всего, как всегда
        self.filter_on()
        self.assertFalse(self.narrow(1))
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS - 5))
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 5))

    def test_dns_on_the_server_turned_on_with_the_checkbox_already_set(self):
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=False, dom_filter=True))
        self.narrow()
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        self.assertFalse(self.narrow(1))

    def test_no_change_no_window(self):
        self.steady()
        for k in range(3):
            self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 10 + k))

    def test_new_rule(self):
        self.steady()
        self.domains.save("dz3", ["other.example"])
        self.addCleanup(self.domains.delete, "dz3")
        self.e.store.mutate(lambda st: (st["lists"].append({"id": "dz3", "kind": "domains", "name": "o", "source": ""}),
                                        st["routing"]["rules"].append({"id": "rz3", "lists": ["dz3"], "outbound": "up:u1",
                                                                       "enabled": True, "comment": ""})))
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10))
        self.assertTrue(self.narrow(2 * self.routes.DOM_WIDE_SECS + 20))

    def test_site_added_to_the_list(self):
        self.steady()
        self.domains.save(self.lid, ["site.example", "new.example"])
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10))

    def test_list_rewritten_with_the_same_sites(self):
        """Ежедневное обновление списка переписывает файл и без перемен — окна нет."""
        self.steady()
        os.utime(self.domains.path_for(self.lid), (1, 1))
        self.domains.save(self.lid, ["site.example"])
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 10))

    def test_rule_exit_changed(self):
        self.steady()
        self.e.store.mutate(lambda st: st["routing"]["rules"][0].update(outbound="block"))
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10))

    def test_default_changed(self):
        """«По умолчанию» сменился: правило, которое вело туда же, куда всё, начинает что-то менять (_policies)."""
        self.steady()
        self.e.store.mutate(lambda st: st["routing"].update(default="block"))
        with self.at(self.routes.DOM_WIDE_SECS + 10):
            self.assertTrue(self.e.dom_wide(self.e.store.snapshot()))

    def test_client_with_own_rules(self):
        pk = "CLIENTPK="
        rule = lambda lid: {"id": "r" + lid, "lists": [lid], "outbound": "up:u1", "enabled": True, "comment": ""}  # noqa: E731
        self.e.store.mutate(lambda st: st["clients"].update({pk: {"rules_mode": "custom", "rules": [rule(self.lid)]}}))
        self.steady_state_only()
        self.domains.save("dz3", ["other.example"])
        self.addCleanup(self.domains.delete, "dz3")
        self.e.store.mutate(lambda st: (st["lists"].append({"id": "dz3", "kind": "domains", "name": "o", "source": ""}),
                                        st["clients"][pk]["rules"].append(rule("dz3"))))
        with self.at(self.routes.DOM_WIDE_SECS + 10):
            self.assertTrue(self.e.dom_wide(self.e.store.snapshot()))

    def test_rule_removed_no_window(self):
        self.domains.save("dz3", ["other.example"])
        self.addCleanup(self.domains.delete, "dz3")
        self.e.store.mutate(lambda st: (st["lists"].append({"id": "dz3", "kind": "domains", "name": "o", "source": ""}),
                                        st["routing"]["rules"].append({"id": "rz3", "lists": ["dz3"], "outbound": "up:u1",
                                                                       "enabled": True, "comment": ""})))
        self.steady()
        self.e.store.mutate(lambda st: st["routing"]["rules"].pop())
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 10))

    def test_panel_restart_keeps_the_window(self):
        self.narrow()
        self.filter_on()
        self.assertFalse(self.narrow(1))
        e = self.restart(60)
        self.assertFalse(self.narrow(60, e))
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 5, e))

    def test_panel_restart_does_not_open_it(self):
        self.steady()
        e = self.restart(self.routes.DOM_WIDE_SECS + 10)
        self.assertTrue(self.narrow(self.routes.DOM_WIDE_SECS + 10, e))

    def test_change_while_the_panel_was_stopped(self):
        self.steady()
        self.e.store.mutate(lambda st: st["routing"]["rules"][0].update(outbound="block"))
        e = self.restart()
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10, e))

    def test_first_start_with_the_filter_on(self):
        """Первый запуск с этим (обновление с 1.24.0): ни файла окна, ни набора с прошлого запуска — окно."""
        self.filter_on()
        self.assertFalse(os.path.exists(self.e._wide_path()))
        self.assertFalse(self.narrow(1))

    def test_broken_file(self):
        self.steady()
        with open(self.e._wide_path(), "w") as f:
            f.write("{")
        e = self.restart()
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10, e))     # как первый запуск: окно, не падение

    def test_off_and_on_again(self):
        self.steady()
        self.filter_on(False)
        self.narrow(self.routes.DOM_WIDE_SECS + 10)
        with open(self.e._wide_path()) as f:
            self.assertFalse(json.load(f)["on"])
        self.filter_on()
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 20))

    def test_rules_before_the_panel_and_exit_state_do_not_open_it(self):
        """Правила «до панели» (_holding: выходы — блок) и выход, который то подключается, то работает: правило по
        доменам в _policies то выбрасывается, то возвращается — окно от этого не открывается."""
        self.e.store.mutate(lambda st: st["routing"].update(default="up:u1"))
        self.steady_state_only()
        st = self.e.store.snapshot()
        self.e._holding = threading.get_ident()
        try:
            with self.at(self.routes.DOM_WIDE_SECS + 10):
                self.e.build_ruleset(self.t, st, None, hold=True)
        finally:
            self.e._holding = None
        self.e.health = {"u1": {"healthy": True}}       # правило и «По умолчанию» — оба выход 1: правило выброшено
        with self.at(self.routes.DOM_WIDE_SECS + 20):
            self.assertFalse(self.e.dom_wide(st))
        self.e.health = {}
        with self.at(self.routes.DOM_WIDE_SECS + 30):
            self.assertFalse(self.e.dom_wide(st))

    def steady_state_only(self):
        self.filter_on()
        with self.at(0):
            self.assertTrue(self.e.dom_wide(self.e.store.snapshot()))
        with self.at(self.routes.DOM_WIDE_SECS + 1):
            self.assertFalse(self.e.dom_wide(self.e.store.snapshot()))

    def test_window_equals_the_set_minimum(self):
        self.assertEqual(self.routes.DOM_WIDE_SECS, dnsproxy.SET_MIN)


if __name__ == "__main__":
    unittest.main()
