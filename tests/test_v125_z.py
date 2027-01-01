"""1.25.0, исправления по проверке З (утечки мимо выхода, установка, обновление, откат): каждый тест падает без своего
исправления. З1 — tests/test_v125_fix.py (HungExitTest), З3 — там же (PerfFixTest.test_hold_rules_not_from_the_pass).
Файл адресов набора «фильтра по DNS» (З8) и полчаса перехвата после его включения (З10) убраны в 1.27.0 (этап 2.3, часть
2) вместе с фильтром — с ними и их тесты.
python3 -m unittest tests.test_v125_z"""
import json
import os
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

from app import config, nftgen  # noqa: E402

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
        for kw in ({}, {"labels": True}):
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
        self.assertEqual((self.e._sni_retry, self.e._dns_retry), (0.0, 0.0))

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
            self.e.clients, self.e._listed = [], True          # клиентов эта панель уже читала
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


def _read(path: str) -> str:
    with open(path) as f:
        return f.read()


def _write(path: str, text: str) -> None:
    with open(path, "w") as f:
        f.write(text)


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
        self.assertIn("ct state new meta mark set", _chain(texts[-1], "p_global"))     # правила по доменам действуют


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
        self.assertIn("no AmneziaWG server image for ARM", self.note("aarch64", "1.24.0"))
        self.assertIn("AWG Router 1.9.2 has no", self.note("arm64", "1.9.2"))

    def test_no_note_otherwise(self):
        self.assertEqual(self.note("x86_64", "1.24.0"), "")
        for v in ("1.25.0", "1.25.1", "1.26.0", "2.0.0", None):
            self.assertEqual(self.note("aarch64", v), "", v)

    def test_called_where_a_panel_is(self):
        """И командой установки поверх, не только `--update` (решения Ч, Ч4а.03), — по скачанной версии, она ещё рядом."""
        sh = _read(os.path.join(ROOT, "install.sh"))
        self.assertIn('if [ "$_had" = 1 ] && [ -n "$_v" ]; then\n      rollback_note "$_new"', sh)


if __name__ == "__main__":
    unittest.main()
