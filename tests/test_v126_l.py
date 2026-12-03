"""1.26.0, исправления по проверке Л (этап 1 — утечки мимо выхода и безопасность): по классу на находку, каждый тест
падает без своего исправления. python3 -m unittest tests.test_v126_l"""
import asyncio
import os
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
from tests.seed import legacy_lists  # noqa: E402

from app import config, lists, quic, socks  # noqa: E402
from app import panel  # noqa: E402
from app.engine import Engine, tunnels  # noqa: E402
from app.engine.common import UpRT  # noqa: E402
from app.api import exits, routing  # noqa: E402


class Req:
    def __init__(self, body):
        self.body = body

    def json(self, limit=None):
        return self.body


class Fixture(unittest.TestCase):
    """Своё состояние на время теста: выходы, списки и правила потом убираются (как в test_v1122)."""

    def setUp(self):
        legacy_lists(panel.store)
        st = panel.store.snapshot()
        self._routing = {"default": st["routing"]["default"], "rules": list(st["routing"]["rules"])}
        self._lists = {l["id"] for l in st["lists"]}
        self._ups = {u["id"] for u in st["upstreams"]}
        self._fetch = mock.patch.object(lists, "_fetch", side_effect=OSError("offline"))
        self._fetch.start()

    def tearDown(self):
        r = self._routing
        panel.store.mutate(lambda st: st.update(routing={"default": r["default"], "rules": r["rules"]}))
        for u in panel.store.snapshot()["upstreams"]:
            if u["id"] not in self._ups:
                exits.del_upstream(Req({"replace": "direct"}), u["id"])
        for l in panel.store.snapshot()["lists"]:
            if l["id"] not in self._lists:
                routing.del_list(None, l["id"])
        self._fetch.stop()

    def exit(self, name="NL", config_text="socks5://198.51.100.9:1080"):
        return exits.add_upstream(Req({"name": name, "config": config_text}))["id"]

    def lst(self, name, src="203.0.113.0/24", kind="manual"):
        return routing.add_list(Req({"kind": kind, "source": src, "name": name}))["id"]

    def rules(self):
        return [(r["comment"], r["lists"], r["outbound"], r.get("balance") or None)
                for r in panel.store.snapshot()["routing"]["rules"]]


# ------------------------------------------------- Л7.17 окно выхода и правило с балансировкой
class ExitWindowBalanceTest(Fixture):
    """Правило с балансировкой хранит первый выход в `outbound` (для панелей до 1.24.0); окно этого выхода считало его
    своим: снятая галочка удаляла всё правило (его сайты — по «По умолчанию», с «Напрямую» — мимо выхода), новый
    список уходил в балансировку."""

    def setUp(self):
        super().setUp()
        self.nl, self.de = self.exit("NL"), self.exit("DE", "socks5://198.51.100.10:1080")
        self.office, self.ru = self.lst("Office"), self.lst("RU2", "198.51.100.0/24")
        routing.put_routing(Req({"default": "direct", "rules": [
            {"lists": [self.office], "outbound": "up:" + self.nl, "balance": [self.nl, self.de],
             "balance_fb": "block", "enabled": True, "comment": "Office"}]}))
        self.before = self.rules()
        self.assertEqual(self.before[0][3], [self.nl, self.de])

    def edit(self, net_lists):
        exits.edit_upstream(Req({"routing": {"domains": "", "domain_lists": [], "net_lists": net_lists}}), self.nl)

    def test_unticked_window_keeps_the_balanced_rule(self):
        self.edit([])                       # окно не показывает Office отмеченным и шлёт пустой выбор
        self.assertEqual(self.rules(), self.before)

    def balanced(self):
        return [r for r in self.rules() if r[0] == "Office"]

    def test_ticked_list_goes_through_this_exit_and_the_balance_stays(self):
        # отметили Office в окне NL: он идёт целиком через NL отдельным правилом, правило балансировки как было
        self.edit([self.office])
        self.assertEqual(self.balanced(), self.before)
        self.assertIn(("", [self.office], "up:" + self.nl, None), self.rules())

    def test_new_list_goes_to_a_rule_through_this_exit(self):
        self.edit([self.ru])
        self.assertEqual(self.balanced(), self.before)                          # балансировка как была
        self.assertIn(("", [self.ru], "up:" + self.nl, None), self.rules())     # новый список — через этот выход

    def test_window_marks_only_whole_rules(self):
        with open(os.path.join(ROOT, "app/static/js/exits.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn("const whole = (r) => r.outbound === out && !(r.balance && r.balance.length);", js)
        self.assertIn("S.routing.rules.filter((r) => whole(r) && r.enabled !== false)", js)
        self.assertIn('th("ex.route_bal"', js)


# ------------------------------------------------- Л3.13 прокси, который не отвечает «через раз»
class _NowThread:
    """Поток проверки прокси выполняется сразу, в том же вызове."""

    def __init__(self, target=None, name=None, daemon=None):
        self.target = target

    def start(self):
        self.target()


class SocksRetryTest(unittest.TestCase):
    """Одна неудачная проверка рабочего прокси уводила клиентов на резерв на минуту (с «Напрямую» — с адреса
    сервера); теперь неудача сразу повторяется, и выход лежит только после двух неудач подряд."""

    def setUp(self):
        e = Engine.__new__(Engine)
        e.health, e._socks_res, e._socks_busy, e._parsed = {}, {}, set(), {}
        e.events, e.trigger = [], lambda: None
        e.event = lambda level, msg: e.events.append((level, msg.key))
        self.e = e
        self.u = {"id": "u1", "name": "P", "config": "socks5://198.51.100.9:1080"}
        self.r = UpRT(3, "h", "k")
        self.r.socks_ip = "198.51.100.9"
        self.r.started = 0
        self.answers = []
        self.sleeps = []
        for p in (mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(tunnels.threading, "Thread", _NowThread),
                  mock.patch.object(tunnels.time, "sleep", self.sleeps.append),
                  mock.patch.object(socks, "check_in", lambda t, conf, ip: self.answers.pop(0))):
            p.start()
            self.addCleanup(p.stop)

    def check(self, now, *answers):
        self.answers = [{"ok": a, "ms": 5, "at": now, "error": None} for a in answers]
        self.e._socks_health(None, self.u, self.r, now, links={self.r.iface: {}})
        self.e._socks_health(None, self.u, self.r, now, links={self.r.iface: {}})   # проход после проверки
        self.assertEqual(self.answers, [], "проверок было меньше, чем ждали")
        return self.e.health["u1"]["healthy"]

    def test_one_failure_of_a_working_proxy_is_retried(self):
        self.assertTrue(self.check(1000, True))
        self.e.events.clear()                                   # «подключается» → «работает»
        self.assertTrue(self.check(1060, False, True))          # не ответил раз — повтор прошёл: выход работает
        self.assertEqual(self.sleeps, [socks.CHECK_RETRY])
        self.assertEqual(self.e.events, [])                     # ни «перестал», ни «снова работает»

    def test_two_failures_in_a_row_mean_down(self):
        self.assertTrue(self.check(1000, True))
        self.e.events.clear()
        self.assertFalse(self.check(1060, False, False))
        self.assertEqual(self.e.events, [("warn", "ev.upstream_failed")])
        # уже лежит: следующая неудача не повторяется (раз в минуту, как раньше)
        self.assertFalse(self.check(1120, False))
        self.assertEqual(self.sleeps, [socks.CHECK_RETRY])

    def test_first_check_after_a_panel_start_is_retried_too(self):
        self.assertTrue(self.check(1000, False, True))

    def test_retry_is_short(self):
        self.assertTrue(5 <= socks.CHECK_RETRY <= 10)


# ------------------------------------------------- Л1.09 посредник правил по доменам не запускается
class HandlerCannotStartTest(unittest.TestCase):
    """Посредник, который не может запуститься (порт занят, не хватает памяти на списки), держит причину часами: всё это
    время сайты из правил по доменам шли по «По умолчанию», с «Напрямую» — мимо выхода. Теперь 80/443 и QUIC таких
    клиентов — в блок; работающий посредник, который упал, — как раньше (решение владельца 2026-11-29, З2)."""

    def setUp(self):
        from tests import test_v121f, test_v125_z
        from app.engine import sni as sni_mod
        self.sni_mod, self.z = sni_mod, test_v125_z
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e, self.t = self.o.e, self.o.t
        self.e.store.mutate(test_v125_z._domain_rule)
        self.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        os.makedirs(os.path.dirname(sni_mod.SNI_BEAT), exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sni_mod, "_trim_log"),
                  mock.patch.object(sni_mod.time, "sleep")):
            p.start()
            self.addCleanup(p.stop)
        self.alive = True
        self.proc = mock.Mock(pid=4321, poll=lambda: None if self.alive else 1)

    def blocked(self) -> bool:
        pol = self.z._chain(self.e.ruleset, "p_global")
        return all(line in pol for line in self.z.WEB)

    def run_pass(self):
        with mock.patch.object(self.sni_mod.subprocess, "Popen", return_value=self.proc):
            self.o.reconcile(self.t)

    def test_start_failure_and_the_pause_after_it_block_the_web(self):
        self.alive = False
        self.run_pass()
        self.assertTrue(self.blocked())
        self.assertEqual(getattr(self.e.sni_state.get("error"), "key", None), "sni.start_failed")
        self.run_pass()                               # следующий проход — в паузе перед новой попыткой
        self.assertTrue(self.blocked())

    def test_alive_but_never_reached_its_loop(self):
        """Жив на 0,5 с, но упал, не написав ни одного пульса (bind после разбора больших списков на 1 vCPU)."""
        self.run_pass()
        self.assertFalse(self.blocked())               # пока жив — перенаправление в него (отказ, не утечка)
        try:
            os.unlink(self.sni_mod.SNI_BEAT)
        except OSError:
            pass
        self.alive = False
        self.run_pass()
        self.assertTrue(self.blocked())

    def test_running_handler_that_crashed_as_before(self):
        self.run_pass()
        with open(self.sni_mod.SNI_BEAT, "a"):
            pass
        os.utime(self.sni_mod.SNI_BEAT, (time.time(), time.time()))
        self.alive = False
        self.run_pass()                                # упал работающим, пауза до минуты
        self.assertEqual(getattr(self.e.sni_state.get("error"), "key", None), "sni.restart_wait")
        self.assertFalse(self.blocked())


# ------------------------------------------------- Л2.01 0-RTT QUIC версии 1 и 2 без бита «фиксированный»
from tests import test_v121  # noqa: E402

ZRTT_V1 = bytes([0x93]) + b"\x00\x00\x00\x01" + bytes([8]) + bytes(range(8)) + bytes(60)      # 0-RTT v1 без бита
ZRTT_V2 = bytes([0xA3]) + bytes.fromhex("6b3343cf") + bytes([8]) + bytes(range(8)) + bytes(60)  # 0-RTT v2 без бита


class QuicZeroRttTest(test_v121.SnifferQuicTest):
    """0-RTT без бита «фиксированный» (RFC 9287 разрешает его сбросить) считался «не QUIC» и получал «пропустить»: это
    решение запоминалось (qdone, conntrack) и доставалось повторам Initial с ClientHello к сайту из правила — всё
    соединение шло обычными правилами, с «Напрямую» — мимо выхода."""

    def test_kind(self):
        self.assertEqual(quic.kind(ZRTT_V1), "quic")
        self.assertEqual(quic.kind(ZRTT_V2), "quic")
        self.assertEqual(quic.kind(bytes([ZRTT_V1[0] | 0x40]) + ZRTT_V1[1:]), "quic")     # с битом — как было
        # неизвестная версия без бита — по-прежнему «не QUIC»: так начинаются пакеты звонков RTP (решение владельца)
        self.assertEqual(quic.kind(bytes([0x90]) + bytes.fromhex("ff00001d") + bytes(60)), "other")
        self.assertEqual(quic.kind(bytes([0x80, 0x60, 0x12, 0x34]) + bytes(60)), "other")
        self.assertEqual(quic.kind(test_v121.chromium()[0]), "initial")

    def test_first_0rtt_does_not_give_the_flow_a_pass(self):
        ds = test_v121.chromium()
        s = self.sniffer(0x2005)
        v = self.run_packets(s, [ds[0], ZRTT_V1, ds[1]])
        self.assertEqual(sorted(v), [(1, True, 0x2005), (2, True, config.MARK_BLOCK), (3, True, 0x2005)])
        self.assertNotIn(config.QUIC_PASS_MARK, [m for m, _ in s.qdone.values()])

    def test_lost_initial_then_0rtt_then_retries(self):
        ds = test_v121.chromium()
        s = self.sniffer(0x2005)
        v = self.run_packets(s, [ZRTT_V1] + ds)
        self.assertEqual(v[0], (1, True, config.MARK_BLOCK))
        self.assertEqual(sorted(v[1:]), [(2, True, 0x2005), (3, True, 0x2005)])

    # тесты родителя здесь не повторяем
    test_match_gets_rule_mark_for_all_held_packets = test_repeat_of_first_packets_gets_same_decision = None
    test_other_policy_passes = test_incomplete_hello_blocked_after_hold = None
    test_not_quic_passes_short_header_blocked = test_udp_of = None


# ------------------------------------------------- Л2.04 неудачная запись адреса в набор «фильтра по DNS»
from tests import test_v125_p31d as p31d  # noqa: E402
from app import dnsproxy  # noqa: E402


class SetWriteFailureTest(p31d.SetWriteTest):
    """Запись адреса в набор один раз не прошла — адрес всё равно считался записанным на 30 минут: следующие ответы на
    имена сайта его не писали и записи не ждали, соединения шли по «По умолчанию», с «Напрямую» — мимо выхода. Теперь
    неудачно записанный адрес следующий ответ пишет снова и ждёт записи; живым он остаётся (его вернёт resync)."""

    def setUp(self):
        super().setUp()
        self.fail = []                         # тексты ошибок для ближайших команд nft

    def fake_run(self, cmd, **kw):
        if self.fail:
            err = self.fail.pop(0)
            with self.lock:
                self.calls.append((time.monotonic(), time.monotonic(), "FAILED " + (kw.get("input") or "")))
            return dnsproxy.subprocess.CompletedProcess(cmd, 1, "", err)
        return super().fake_run(cmd, **kw)

    def ok_calls(self):
        return [c for c in self.calls if not c[2].startswith("FAILED")]

    def test_failed_write_is_written_again_by_the_next_answer(self):
        net, p = self._proxy()
        net.ips.update({"www.youtube.com.": "192.0.2.40", "m.youtube.com.": "192.0.2.40"})
        self.fail = ["Error: Could not process rule: Device or resource busy"]

        async def go():
            await resolve(p, p31d.q_msg("www.youtube.com"))
            self.assertIsNone(self.kernel.left("192.0.2.40"))          # не записан
            t0 = time.monotonic()
            await resolve(p, p31d.q_msg("m.youtube.com", qid=2))
            return t0, time.monotonic()
        t0, t1 = self._run(go)
        self.assertEqual(len(self.calls), 2)                            # вторая команда — от следующего ответа
        self.assertGreater(self.kernel.left("192.0.2.40"), 1700)
        self.assertGreaterEqual(t1, self.written("192.0.2.40"))         # и ответ ждал её
        self.assertIn("192.0.2.40", p.live)

    def test_failed_in_the_window_comes_back_with_resync(self):
        """Доп. 1 к Л2.04: в окне «полчаса перехвата» набора нет — запись отказывает «No such file or directory»; адрес
        остаётся живым, и resync (новая таблица с набором) его возвращает."""
        net, p = self._proxy()
        net.ips["www.youtube.com."] = "192.0.2.41"
        self.fail = ["Error: No such file or directory; did you mean set 'local4'"]

        async def go():
            await resolve(p, p31d.q_msg("www.youtube.com"))
            p.resync()
            for _ in range(100):
                await asyncio.sleep(0.02)
                if self.kernel.left("192.0.2.41"):
                    break
        self._run(go)
        self.assertGreater(self.kernel.left("192.0.2.41") or 0, 1700)

    def test_nft_error_lines_are_throttled(self):
        out = []
        with mock.patch("builtins.print", side_effect=lambda *a, **k: out.append(a[0])), \
                mock.patch.dict(dnsproxy._nft_err, {"at": 0.0, "n": 0}), \
                mock.patch.object(dnsproxy.time, "monotonic", return_value=1000.0):
            for _ in range(5):
                dnsproxy._nft_error("Error: busy")
        self.assertEqual(len(out), 1)

    # тесты родителя здесь не повторяем
    for _n in [n for n in dir(p31d.SetWriteTest) if n.startswith("test_")]:
        locals()[_n] = None
    del _n


def resolve(p, q):
    return p31d.resolve(p, q)


if __name__ == "__main__":
    unittest.main()
