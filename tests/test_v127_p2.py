"""1.27.0, этап 2.3, часть 2а: «фильтр по DNS» и «Запасной DNS для „Напрямую“» убраны (решение владельца 2026-12-05).
Что от них остаётся у людей после обновления с 1.26.0 — настройки в state.json и в резервных копиях, файлы фильтра в папке
данных, его таблица nftables awgr_dom — убирается один раз; правила панели больше не знают бита фильтра; DNS на сервере не
спрашивает запасной, даже если в его настройках остались старые поля; на «Сервере» нет ни полей, ни строк о них. Каждая
защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория).
python3 -m unittest tests.test_v127_p2"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import config, nftgen, routernet  # noqa: E402
from app.store import DNS_GONE, DNS_GONE_FILES, UPGRADES, Store  # noqa: E402

GONE = ("dom_filter", "fallback_dns", "fallback_dns_on")


def read(*parts) -> str:
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def old_state() -> dict:
    """state.json 1.26.0 с включёнными фильтром и запасным DNS."""
    return {"settings": {"panel_dns": True, "panel_dns_enc": "doh", "client_dns": ["1.1.1.1"], "docker_visible": True,
                         "dom_filter": True, "fallback_dns": ["77.88.8.8"], "fallback_dns_on": True},
            "upgraded": ["rule_names", "client_bot", "bot_switch"]}


# ================================================================================ настройки и файлы после обновления
class UpgradeTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.path = os.path.join(self.d, "state.json")

    def write(self, st):
        with open(self.path, "w") as f:
            json.dump(st, f)

    def touch(self, *names):
        for n in names:
            with open(os.path.join(self.d, n), "w") as f:
                f.write("{}")

    def test_from_1_26_0(self):
        """Обновление с 1.26.0: три настройки — прочь (и с диска), соседние — как были; файлы фильтра — прочь, чужие
        файлы папки данных — на месте."""
        self.write(old_state())
        self.touch(*DNS_GONE_FILES, "dns-stats.json")
        st = Store(self.path).state
        s = st["settings"]
        for k in GONE:
            self.assertNotIn(k, s)
        self.assertEqual((s["panel_dns"], s["panel_dns_enc"], s["docker_visible"]), (True, "doh", True))
        self.assertEqual(st["upgraded"], list(UPGRADES))
        with open(self.path) as f:
            on_disk = json.load(f)["settings"]
        for k in GONE:
            self.assertNotIn(k, on_disk)
        for n in DNS_GONE_FILES:
            self.assertFalse(os.path.exists(os.path.join(self.d, n)), n)
        self.assertTrue(os.path.exists(os.path.join(self.d, "dns-stats.json")))
        self.assertEqual(set(DNS_GONE_FILES), {"dns-set.json", "dns-set-wg.json", "dom-wide.json"})

    def test_protocol_sections_too(self):
        """Ветка 1.27.0 до части 2 писала настройки протоколов (settings.wg): и оттуда. (DNS этого блока — тоже прочь: он
        общий у всех протоколов, этап 2.4, часть 2б, store.DNS_SHARED.)"""
        st = old_state()
        st["settings"]["wg"] = {"panel_dns": True, "dom_filter": True, "fallback_dns_on": True, "docker_visible": True}
        self.write(st)
        wg = Store(self.path).state["settings"]["wg"]
        self.assertIs(wg.get("docker_visible"), True)
        self.assertNotIn("panel_dns", wg)
        for k in GONE:
            self.assertNotIn(k, wg)

    def test_once_and_no_rewrite_on_every_start(self):
        """Второй запуск: файлы не трогает, state.json не переписывает. Прежде отметки однократных исправлений
        переставляли друг друга (каждая — в конец), и состояние записывалось при каждом запуске панели."""
        self.write(old_state())
        Store(self.path)
        self.touch("dns-set.json")
        before = os.stat(self.path).st_mtime_ns
        time.sleep(0.01)
        s = Store(self.path)
        self.assertFalse(s._upgrade())
        self.assertEqual(os.stat(self.path).st_mtime_ns, before)
        self.assertTrue(os.path.exists(os.path.join(self.d, "dns-set.json")))

    def test_new_install(self):
        st = Store(self.path).state
        self.assertIn(DNS_GONE, st["upgraded"])
        self.assertFalse(Store.dns_gone_once(st))

    def test_backup_of_1_26_0(self):
        """Восстановление копии 1.26.0: три настройки не берутся, остальное — как было; отметка — в восстановленном."""
        from app.api import backup
        from app.store import DEFAULT_STATE
        st = json.loads(json.dumps(DEFAULT_STATE))
        st["settings"].update(old_state()["settings"])
        st["upgraded"] = ["rule_names", "client_bot", "bot_switch"]
        new = backup.clean_backup_state(st)
        for k in GONE:
            self.assertNotIn(k, new["settings"])
        self.assertTrue(new["settings"]["panel_dns"])
        self.assertTrue(new["settings"]["docker_visible"])
        self.assertIn(DNS_GONE, new["upgraded"])


# ================================================================================ правила nftables
def _chain(txt: str, name: str) -> str:
    start = txt.index(f"\tchain {name} {{")
    return txt[start:txt.index("\n\t}", start) + 3]


class RulesetTest(unittest.TestCase):
    """Правила панели — без бита фильтра (0x80000000): c_quic стирает чужую метку целиком, «Напрямую» — просто accept,
    страховки «бит не маршрутизируется» в c_forward нет; набора dom4 и таблицы awgr_dom нигде."""

    def gen(self, ifaces=("awg0",)):
        gp = {"rules": [(["ru"], 1)], "default": "direct", "domain": [(["yt"], 1)]}
        return nftgen.generate(list(ifaces), {"ru": ["5.3.0.0/16"]}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                               gp, {}, 10443, quic=True, labels=True, slots={})

    def test_no_bit(self):
        for ifs in (("awg0",), ("awg0", "awgw0")):
            t = self.gen(ifs)
            for x in ("0x80000000", "0x7fffffff", "dom4", nftgen.OLD_DOM_TABLE):
                self.assertNotIn(x, t, (ifs, x))
            self.assertIn("meta mark set 0x0", _chain(t, "c_quic"))
            self.assertEqual(_chain(t, "o_direct"), "\tchain o_direct {\n\t\taccept\n\t}")
            self.assertIn("udp dport 443 meta mark != 0x0", _chain(t, "c_prerouting"))
            self.assertIn("\t\ttcp dport { 80, 443 } ct state new meta mark set", _chain(t, "p_global"))

    def test_no_generator_switch(self):
        import inspect
        self.assertNotIn("dom_filter", inspect.signature(nftgen.generate).parameters)
        self.assertFalse(hasattr(config, "DOM_BIT"))
        self.assertFalse(os.path.exists(os.path.join(ROOT, "app", "nftset.py")))

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c — только от root")
    def test_kernel_accepts(self):
        for ifs in (("awg0",), ("awg0", "awgw0")):
            text = self.gen(ifs).replace(f"queue num {config.QUIC_QUEUE} bypass", "accept")   # nft_queue есть не везде
            r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


# ================================================================================ таблица фильтра прежнего выпуска
class OldTableTest(unittest.TestCase):
    """Таблица awgr_dom 1.26.0 (в режиме хоста — на самом хосте, в режиме контейнера — в сети цели) ставила пакетам клиентов
    к адресам набора бит 0x80000000, который правила 1.27.0 больше не снимают. Она убирается после своего набора правил,
    раз на цель; не вышло — следующий проход пробует снова; при остановке и в сети входа — тоже."""

    def eng(self):
        from app.engine import Engine
        return Engine.__new__(Engine)

    def deletes(self, t):
        return [c.args[0] for c in t.ns.call_args_list if c.args[0] == ["nft", "delete", "table", "ip", "awgr_dom"]]

    def test_once_per_target(self):
        e, t = self.eng(), mock.Mock(key="k1")
        with mock.patch.object(config, "DRY_RUN", False):
            e._drop_old_dom(t)
            e._drop_old_dom(t)
            self.assertEqual(len(self.deletes(t)), 1)
            t2 = mock.Mock(key="k2")                     # перезапуск сервера, смена режима — новая цель
            e._drop_old_dom(t2)
            self.assertEqual(len(self.deletes(t2)), 1)

    def test_failure_tries_again(self):
        e, t = self.eng(), mock.Mock(key="k1")
        t.ns.side_effect = [OSError("nsenter"), subprocess.CompletedProcess([], 0, "", "")]
        with mock.patch.object(config, "DRY_RUN", False):
            e._drop_old_dom(t)
            e._drop_old_dom(t)
            e._drop_old_dom(t)
        self.assertEqual(t.ns.call_count, 2)

    def test_demo_does_nothing(self):
        e, t = self.eng(), mock.Mock(key="k1")
        with mock.patch.object(config, "DRY_RUN", True):
            e._drop_old_dom(t)
        t.ns.assert_not_called()

    def test_in_a_pass_after_the_ruleset(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        cmds = []

        def keep(cmd, **kw):
            cmds.append(list(cmd))
            return o.ns(cmd, **kw)
        o.t.ns.side_effect = keep
        o.reconcile(o.t)
        rules = [i for i, c in enumerate(cmds) if c[:2] == ["nft", "-f"] and c[2].endswith("ruleset.nft")]
        drop = [i for i, c in enumerate(cmds) if c == ["nft", "delete", "table", "ip", "awgr_dom"]]
        self.assertTrue(rules)
        self.assertEqual(len(drop), 1)
        self.assertLess(rules[0], drop[0])
        o.reconcile(o.t)                                # тот же сервер — второй раз не убирается
        self.assertEqual(len([c for c in cmds if c == ["nft", "delete", "table", "ip", "awgr_dom"]]), 1)

    def test_teardown_and_input(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.e.target = o.t
        with mock.patch.object(o.e, "_drop_hold"), mock.patch.object(o.e, "_clear_shaping"), \
                mock.patch.object(o.e, "_input_rule"):
            o.e.teardown()
        self.assertEqual(len(self.deletes(o.t)), 1)
        srv = mock.Mock()
        srv.ns.return_value = subprocess.CompletedProcess([], 0, "[]", "")
        routernet.clean_input(srv)
        self.assertEqual(len(self.deletes(srv)), 1)


# ================================================================================ DNS на сервере
class DnsTest(unittest.TestCase):
    def test_panel_config_without_the_old_keys(self):
        """Настройки, которые панель пишет для dnsproxy.py: без набора, файла адресов и запасного."""
        from tests import test_v121f
        from tests.test_v125_z import _domain_rule
        from app.engine import dns as dns_mod, sni as sni_mod
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.e.store.mutate(_domain_rule)
        o.e.store.mutate(lambda st: st["settings"].update(panel_dns=True, dom_filter=True, fallback_dns=["77.88.8.8"],
                                                          fallback_dns_on=True))
        o.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        with mock.patch.object(sni_mod.subprocess, "Popen", return_value=mock.Mock(pid=4321, poll=lambda: None)), \
                mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(sni_mod, "_trim_log"):
            o.reconcile(o.t)
        with open(dns_mod.DNS_CONF) as f:
            cfg = json.load(f)
        for k in ("set_file", "set_nl", "direct_fallback"):
            self.assertNotIn(k, cfg)
        self.assertNotIn("set", cfg["dom"])
        self.assertTrue(cfg["dom"]["policies"])                  # правило по доменам — на месте

    def test_old_keys_in_its_config_ignored(self):
        """dnsproxy.py с настройками прежней панели (запасной, набор): общие серверы молчат — имя получает SERVFAIL, к
        запасному не идёт ничего, nft не запускается."""
        from tests.test_v125_p31 import Net, ask, proxy, run, settle
        net = Net()
        net.mode["1.1.1.1"] = "rst"
        p = proxy(net, direct_fallback=["77.88.8.8"])
        p.dom = dict(p.dom, set=["awgr", "dom4"])

        async def go():
            r = await ask(p, "a.example")
            await settle(p)
            return r
        with mock.patch("subprocess.run") as run_:
            self.assertEqual(run(go)[0], "SF")
        run_.assert_not_called()
        self.assertEqual({x[1] for x in net.seen}, {"1.1.1.1"})

    def test_no_fallback_anywhere_in_dnsproxy(self):
        src = read("app", "dnsproxy.py")
        for x in ("direct_fallback", "fb_", "inflight_fb", "nft", "dom4", "SET_"):
            self.assertNotIn(x, src, x)

    def test_view_says_only_direct_down(self):
        import types
        from app.engine import Engine
        from app.engine import dns as edns
        e = Engine.__new__(Engine)
        e.dns_state = {"state": "on", "listen": "10.8.1.1", "encrypt": "doh"}
        e.dns = types.SimpleNamespace(proc=types.SimpleNamespace(pid=4242))
        path = os.path.join(tempfile.mkdtemp(), "dns-stats.json")
        now = time.time()
        with open(path, "w") as f:      # файл, который написал dnsproxy.py 1.26.0 (до перезапуска после обновления)
            json.dump({"pid": 4242, "at": now, "direct_ok_at": now - 60, "direct_fail_at": now - 5,
                       "fallback": ["77.88.8.8"], "fb_paths": {"0": [now - 300, now - 50]}}, f)
        with mock.patch.object(edns, "DNS_STATS", path), mock.patch.object(config, "DRY_RUN", False):
            v = e.dns_view()
        self.assertTrue(v.get("direct_down"))
        self.assertNotIn("fallback", v)


# ================================================================================ вкладка «Сервер»
class ServerTabTest(unittest.TestCase):
    REMOVED = ("srv.dom_filter", "srv.dom_filter_hint", "srv.dom_filter_needs_dns", "srv.pdns_fb", "srv.pdns_fb_hint",
               "srv.pdns_fb_used", "srv.pdns_fb_down", "srv.fallback_dns_empty", "srv.fallback_dns_many",
               "srv.bad_fallback_dns", "srv.fallback_dns_self")

    def test_no_fields(self):
        js = read("app", "static", "js", "server.js")
        for x in ("s-domf", "s-fb", "dom_filter", "fallback_dns", "pdns_fb"):
            self.assertNotIn(x, js, x)

    def test_texts(self):
        i18n = read("app", "static", "i18n.js")
        for k in self.REMOVED:
            self.assertNotIn(f'"{k}"', i18n, k)
        lines = re.findall(r'"srv\.pdns_direct_down": "([^"]+)"', i18n)
        self.assertEqual(len(lines), 4)                          # ru, en, zh, fa
        for x in lines:
            self.assertNotRegex(x.lower(), r"запасн|fallback|备用|پشتیبان")
        # только сама строка, без подсказки, что вписать (владелец 2026-12-07 16:54, вариант «а»): что делать — в README
        self.assertEqual(lines, ["Серверы DNS не отвечают напрямую", "The DNS servers don't answer directly",
                                 "DNS 服务器直连时没有响应", "سرورهای DNS به‌طور مستقیم پاسخ نمی‌دهند"])

    def test_backend_texts(self):
        for name in ("i18n.py", "uitext.py"):
            p = os.path.join(ROOT, "app", name)
            if os.path.exists(p):
                src = read("app", name)
                for k in ("fallback_dns", "dom_filter"):
                    self.assertNotIn(k, src, (name, k))


if __name__ == "__main__":
    unittest.main()
