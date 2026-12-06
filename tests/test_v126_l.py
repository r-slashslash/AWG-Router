"""1.26.0, исправления по проверке Л (этап 1 — утечки мимо выхода и безопасность): по классу на находку, каждый тест
падает без своего исправления. python3 -m unittest tests.test_v126_l"""
import asyncio
import os
import re
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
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


# ------------------------------------------------- Л2.10 откат на 1.24.0 и обратно с «фильтром по DNS»
from tests import test_v125_z as vz  # noqa: E402


class RollbackWindowTest(vz.DomWideTest):
    """dom-wide.json с прошлого запуска говорил «фильтр уже был включён», а набор адресов пуст: между запусками работала
    1.24.0 (она этот файл не трогает и набор не сохраняет), устройства узнали адреса у неё — полчаса перехвата не
    открывались, и сайты из правил шли по запомненным адресам мимо обработчика."""

    def test_rollback_and_back_opens_the_window(self):
        self.steady()
        # 1.26.0 остановилась в начале теста (файл набора записан тогда), полтора часа работала 1.24.0, снова 1.26.0
        e = self.restart(0)
        self.assertFalse(self.narrow(3 * self.routes.DOM_WIDE_SECS, e))
        self.assertTrue(self.narrow(5 * self.routes.DOM_WIDE_SECS, e))        # окно кончилось

    def test_no_set_file_opens_the_window(self):
        self.steady()
        e = self.restart(self.routes.DOM_WIDE_SECS + 10, set_file=False)
        self.assertFalse(self.narrow(self.routes.DOM_WIDE_SECS + 10, e))

    # тесты родителя здесь не повторяем
    for _n in [n for n in dir(vz.DomWideTest) if n.startswith("test_")]:
        locals()[_n] = None
    del _n


# ------------------------------------------------- Л10.07 + Л4.10 файл имён клиентов (clientsTable)
from app import awgserver  # noqa: E402


class ClientsTableShapeTest(unittest.TestCase):
    """clientsTable — правильный JSON не того вида (null, число, строка вместо записи): разбор падал, панель теряла
    список клиентов, а после перезапуска — их личные настройки (свой выход, «Блокировать», сроки и лимиты): клиент со
    своим выходом шёл напрямую. Испорченный файл при следующей записи молча переписывался почти пустым (Л4.10)."""

    def setUp(self):
        self.e = panel.engine
        self.e.reconcile()
        self.t = self.e.target
        self.conf = self.t.read_file(self.t.conf_path)
        self.table = self.t.read_file(self.t.clients_table_path)
        self.c = self.e.clients[0]
        self.st_clients = (panel.store.snapshot().get("clients") or {}).copy()

    def tearDown(self):
        self.t.write_file(self.t.conf_path, self.conf)
        self.t.write_file(self.t.clients_table_path, self.table, 0o644)
        panel.store.mutate(lambda st: st.__setitem__("clients", self.st_clients))
        folder = os.path.dirname(self.t.clients_table_path)
        root = getattr(self.t, "root", "")
        for n in os.listdir(root + folder) if root and os.path.isdir(root + folder) else ():
            if n.startswith("clientsTable.broken-"):
                os.unlink(os.path.join(root + folder, n))
        self.e.reconcile()

    def test_parser_tolerates_any_shape(self):
        k = self.c["public_key"]
        for raw in ("null", "5", '"x"', "true", f'[{{"clientId": "{k}", "userData": "x"}}]', f'{{"{k}": "x"}}',
                    '[1, null, {"clientId": 5}]', '[{"clientId": '):
            rows = awgserver.parse_clients_table(raw)
            self.assertIsInstance(rows, list, raw)
            self.assertTrue(all(isinstance(r["userData"], dict) for r in rows if "userData" in r), raw)
            self.assertTrue(awgserver.clients_table_odd(raw), raw)
        self.assertFalse(awgserver.clients_table_odd(self.table))
        self.assertFalse(awgserver.clients_table_odd(None))

    def test_null_keeps_clients_and_their_own_exit(self):
        pk, ip = self.c["public_key"], self.c["ip"]
        panel.store.mutate(lambda st: st.setdefault("clients", {}).setdefault(pk, {}).update(outbound="block"))
        self.t.write_file(self.t.clients_table_path, "null", 0o644)
        self.e.clients = []                                        # как после перезапуска панели
        self.e.reconcile()
        self.assertIn(pk, [c["public_key"] for c in self.e.clients])
        _gp, cps = self.e._policies(panel.store.snapshot())
        self.assertIn(ip, cps)                                     # личная политика клиента на месте
        self.assertEqual(cps[ip]["default"], "block")

    def test_any_failure_to_read_names_keeps_personal_settings(self):
        pk, ip = self.c["public_key"], self.c["ip"]
        panel.store.mutate(lambda st: st.setdefault("clients", {}).setdefault(pk, {}).update(outbound="block"))
        self.e.clients = []
        real = awgserver.parse_clients_table
        with mock.patch.object(awgserver, "parse_clients_table", side_effect=RuntimeError("future bug")):
            self.e.reconcile()
        self.assertIs(awgserver.parse_clients_table, real)
        _gp, cps = self.e._policies(panel.store.snapshot())
        self.assertIn(ip, cps)

    def test_odd_file_is_kept_before_rewrite(self):
        odd = '[{"clientId": "' + self.c["public_key"] + '", "userData": "x"}, {"clientId": '
        self.t.write_file(self.t.clients_table_path, odd, 0o644)
        with mock.patch.object(self.e, "event") as ev:
            self.e.srv.update_client(self.c["public_key"], name="Renamed")
        keys = [c.args[1].key for c in ev.call_args_list]
        self.assertIn("ev.clients_table_kept", keys)
        kept = [c.args[1].p["file"] for c in ev.call_args_list if c.args[1].key == "ev.clients_table_kept"][0]
        self.assertEqual(self.t.read_file(kept), odd)
        rows = awgserver.parse_clients_table(self.t.read_file(self.t.clients_table_path))
        self.assertIn("Renamed", [r["userData"].get("clientName") for r in rows])


# ------------------------------------------------- Л4.02 AllowedIPs клиентов в копии с сервером
from tests.test_v121f import KEY_B, SRV  # noqa: E402
from app.api import backup  # noqa: E402
from app.web import HTTPError  # noqa: E402


class BackupAllowedIpsTest(unittest.TestCase):
    """Копия «и сервер AWG» с неверным AllowedIPs клала сервер, с 0.0.0.0/0 — уводила весь трафик сервера в туннель
    (на хосте — без связи, SSH и панели). Остальные поля копии проверялись, это — нет."""

    def clean(self, allowed, extra=None):
        conf = SRV + f"\n[Peer]\nPublicKey = {KEY_B}\nAllowedIPs = {allowed}\n"
        return backup.clean_server_files({"conf": "awg0.conf", "files": {"awg0.conf": conf, **(extra or {})}}, "host")

    def test_refused(self):
        for v in ("0.0.0.0/0", "10.8.1.2/32, 0.0.0.0/0", "::/0, 10.8.1.2/32", "garbage", "10.8.1.2/33", "",
                  "fd00::2/128"):
            with self.assertRaises(HTTPError, msg=v) as cm:
                self.clean(v)
            self.assertEqual(cm.exception.detail.p, {"field": "server.peers.AllowedIPs"}, v)

    def test_disabled_client_checked_too(self):
        conf = SRV + f"\n#awgr:disabled\n# [Peer]\n# PublicKey = {KEY_B}\n# AllowedIPs = 0.0.0.0/0\n"
        with self.assertRaises(HTTPError):
            backup.clean_server_files({"conf": "awg0.conf", "files": {"awg0.conf": conf}}, "host")

    def test_accepted(self):
        for v in ("10.8.1.2/32", "10.8.1.5/32, 192.168.10.0/24", "10.8.1.2/32, fd00::2/128", "10.8.1.2"):
            sc, _ = self.clean(v)
            self.assertEqual(sc.peers[0].allowed_ips, v)

    def test_odd_clients_table_in_a_backup_does_not_break_restore(self):
        """Л10.07: clientsTable копии — null или запись со строкой — восстановление не падает «внутренней ошибкой»."""
        for raw in ("null", "5", f'[{{"clientId": "{KEY_B}", "userData": "x"}}]'):
            _sc, files = self.clean("10.8.1.2/32", {"clientsTable": raw})
            self.assertIsInstance(awgserver.parse_clients_table(files["clientsTable"]), list)


# ------------------------------------------------- Л1.07 служебный адрес Azure; Л10.06 ufw после смены порта
from app import nftgen  # noqa: E402


class AzureWireServerTest(unittest.TestCase):
    """На сервере в Azure клиент VPN доставал 168.63.129.16 (WireServer: сертификаты и защищённые настройки машины) —
    то, что на самой машине агент Azure открывает только root."""

    def test_forward_rejects_it(self):
        for default in (1, "direct", "block"):
            txt = nftgen.generate("awg0", {}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                                  {"rules": [], "default": default}, {})
            fwd = txt.split("chain c_forward {")[1].split("\n\t}")[0]
            line = 'iifname "awg0" ip daddr 168.63.129.16 reject with icmp type admin-prohibited'
            self.assertIn(line, fwd, default)
            self.assertLess(fwd.index(line), fwd.index("meta mark"))

    def test_route_check_says_block(self):
        r = panel.engine.trace(None, "168.63.129.16")
        self.assertEqual((r["result"], r["steps"][0].key), ("block", "tr.cloud_meta"))

    def test_network_test_checks_it(self):
        with open(os.path.join(ROOT, "tests", "netns_e2e.py"), encoding="utf-8") as f:
            self.assertIn('"azure": "168.63.129.16"', f.read())


class UfwAfterPortChangeTest(unittest.TestCase):
    """Сервер «на хосте» с ufw: новый порт открывался в ufw до смены; занят другой программой — смена не удалась, а порт
    в ufw оставался открытым, и та программа становилась видна из интернета."""

    def setUp(self):
        from app import system, users
        self.system, self.users = system, users
        self.t = mock.MagicMock(spec=system.HostTarget)
        self.t.kind = "host"
        self.t.conf_path, self.t.clients_table_path = "/etc/amnezia/amneziawg/awg0.conf", "/x/clientsTable"
        self.t.read_file.return_value = "[Interface]\nListenPort = 51820\n"
        self.opened = []
        p = mock.patch.object(system, "open_firewall_udp", side_effect=lambda t, port: self.opened.append(port))
        p.start()
        self.addCleanup(p.stop)
        self.m = users.ServerManager.__new__(users.ServerManager)
        self.m.e = mock.Mock()
        self.sc = mock.Mock()
        self.sc.render.return_value = "[Interface]\nListenPort = 40000\n"

    def test_failed_change_opens_nothing(self):
        self.t.change_port.side_effect = self.system.SysError("Address in use")
        with self.assertRaises(self.users.UserError):
            self.m._write(self.t, self.sc, port=(51820, 40000))
        self.assertEqual(self.opened, [])

    def test_successful_change_opens_the_new_port(self):
        self.m._write(self.t, self.sc, port=(51820, 40001))
        self.assertEqual(self.opened, [40001])

    def test_put_server_does_not_open_it_early(self):
        with open(os.path.join(ROOT, "app", "users.py"), encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("    def update_server("):src.index("\n    def ", src.index("    def update_server(") + 10)]
        self.assertNotIn("open_firewall_udp", body)


# ------------------------------------------------- Л8.09 (+ Л9.10, Е5) набор «фильтра по DNS» в своей таблице
import shutil  # noqa: E402
import subprocess  # noqa: E402


def _gen_dom(**kw):
    gp = {"rules": [(["ru"], 1)], "default": "direct", "domain": [(["yt"], 1)]}
    return nftgen.generate("awg0", {"ru": ["5.3.0.0/16"]}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                           gp, {}, 10443, dom_filter=True, **kw)


def _chain(txt, name):
    start = txt.index(f"\tchain {name} {{")
    return txt[start:txt.index("\n\t}", start) + 3]


class DomTableRulesetTest(unittest.TestCase):
    """С большим списком сетей запись адреса в набор шла дольше, чем ответ DNS её ждёт (nft читал всю таблицу), и первое
    соединение к новому сайту из правила шло мимо выхода. Набор — в своей таблице: пересборка таблицы панели его не
    трогает; правила панели смотрят на бит, который ставит её цепочка; бит снимается до маршрутизации."""

    def test_own_table(self):
        t = nftgen.dom_ruleset("awg0")
        self.assertNotIn("delete table", t)                           # набор с адресами остаётся
        self.assertIn(f"table ip {nftgen.DOM_TABLE} {{", t)
        self.assertIn("flags timeout", t)
        self.assertIn("type filter hook prerouting priority mangle + 4;", t)   # раньше c_quic (+5) и c_prerouting (+10)
        self.assertIn(f"ip daddr @dom4 meta mark set meta mark | {config.DOM_BIT:#x} return", t)
        self.assertIn('iifname != "awg0" return', t)
        self.assertIn("ip daddr { 0.0.0.0/8, 10.0.0.0/8", t)            # местные сети — без бита
        self.assertIn(nftgen.DOM_CLEAR, t)                               # чужой бит снимается

    def test_main_table_checks_the_bit(self):
        txt = _gen_dom(quic=True)
        self.assertNotIn("set dom4", txt)
        pol = _chain(txt, "p_global")
        self.assertIn(f"{nftgen.DOM_MATCH}tcp dport {{ 80, 443 }} ct state new meta mark set", pol)
        self.assertIn(f"ct status dnat {nftgen.DOM_CLEAR} accept", pol)
        self.assertIn(nftgen.DOM_MATCH + "queue", _chain(txt, "c_quic"))
        # c_quic стирает чужую метку, но не бит набора
        self.assertIn(f"meta mark set meta mark & {config.DOM_BIT:#x}", _chain(txt, "c_quic"))
        self.assertNotIn("meta mark set 0x0\n", _chain(txt, "c_quic"))

    def test_bit_is_never_routed(self):
        for kw in ({}, {"quic": True}):
            txt = _gen_dom(**kw)
            self.assertIn(f"{nftgen.DOM_CLEAR} accept", _chain(txt, "o_direct"))
            self.assertIn(f'iifname "awg0" {nftgen.DOM_MATCH}reject', _chain(txt, "c_forward"))
        # вердикт очереди — без бита: пакет, который очередь пропустила как был (bypass), — не «вердикт»
        pre = _chain(_gen_dom(quic=True), "c_prerouting")
        self.assertIn(f"meta mark & {0xFFFFFFFF ^ config.DOM_BIT:#x} != 0x0", pre)
        self.assertNotIn("udp dport 443 meta mark != 0x0 ", pre)

    def test_bit_free(self):
        """Бит не пересекается с метками панели и битами вердикта QUIC."""
        used = (config.QUIC_SLOT_MASK | config.RULE_LIM_MASK | config.QUIC_CT_BIT | 0xFFFF)
        self.assertEqual(config.DOM_BIT & used, 0)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "нужны root и nft")
    def test_kernel_keeps_the_set_over_a_panel_rebuild(self):
        """Настоящий nftables в своей сети: адрес в наборе, таблица панели пересоздаётся (delete + create) дважды, своя
        таблица ставится заново — адрес на месте (окно Е5 закрыто), и запись через netlink с большим списком рядом
        проходит без программы nft."""
        script = f"""
import subprocess, sys
sys.path.insert(0, {ROOT!r})
from app import nftgen, nftset
from tests.test_v126_l import _gen_dom
def nft(*a, inp=None):
    return subprocess.run(["nft", *a], input=inp, capture_output=True, text=True)
assert nft("-f", "-", inp=nftgen.dom_ruleset("awg0")).returncode == 0
assert nft("-f", "-", inp=_gen_dom()).returncode == 0
assert nftset.write(nftgen.DOM_TABLE, nftgen.DOM_SET, [("192.0.2.77", 1800)]) == ""
for _ in range(2):
    r = nft("-f", "-", inp=_gen_dom()); assert r.returncode == 0, r.stderr
r = nft("-f", "-", inp=nftgen.dom_ruleset("awg0")); assert r.returncode == 0, r.stderr
print("192.0.2.77" in nft("list", "set", "ip", nftgen.DOM_TABLE, nftgen.DOM_SET).stdout)
"""
        r = subprocess.run(["unshare", "-n", sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
                           cwd=ROOT)
        self.assertEqual(r.stdout.strip(), "True", r.stderr)


class DomTableEngineTest(unittest.TestCase):
    """Движок: своя таблица ставится, пока фильтр выбран (и в окне «полчаса перехвата» — записи в набор тогда проходят,
    Л9.10), раз на цель; заново — когда таблицу панели сбросили (тогда DNS возвращает адреса, SIGUSR1); фильтр
    выключили — таблицы нет; DNS на сервере пишет в неё и через netlink."""

    def setUp(self):
        from tests import test_v121f
        self.o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        self.o.setUp()
        self.addCleanup(self.o.doCleanups)
        self.e, self.t = self.o.e, self.o.t
        self.cmds = []
        ns = self.o.ns
        self.set_present = True

        def keep(cmd, **kw):
            self.cmds.append(list(cmd))
            if cmd[:3] == ["nft", "list", "set"]:
                return subprocess.CompletedProcess(cmd, 0 if self.set_present else 1, "", "")
            return ns(cmd, **kw)
        self.t.ns.side_effect = keep
        self.dns = mock.Mock()
        self.dns.proc.poll.return_value = None

    def applied(self):
        return [c for c in self.cmds if c[:2] == ["nft", "-f"] and c[2].endswith("dom.nft")]

    def deleted(self):
        return [c for c in self.cmds if c[:4] == ["nft", "delete", "table", "ip"] and c[4] == nftgen.DOM_TABLE]

    def st(self, on=True):
        self.e.store.mutate(lambda st: st["settings"].update(panel_dns=on, dom_filter=on))
        return self.e.store.snapshot()

    def test_once_per_target_and_again_after_a_reset(self):
        st = self.st()
        self.e._sync_dom_table(self.t, st)
        self.e._sync_dom_table(self.t, st)
        self.assertEqual(len(self.applied()), 1)
        self.e.dns = self.dns
        self.set_present = False                                  # правила сбросили целиком — набора нет
        self.e._sync_dom_table(self.t, st, force=True)
        self.assertEqual(len(self.applied()), 2)
        self.dns.proc.send_signal.assert_called_once()

    def test_main_table_rebuild_sends_no_resync(self):
        st = self.st()
        self.e.dns = self.dns
        self.e._sync_dom_table(self.t, st)
        self.e._sync_dom_table(self.t, st, force=True)            # таблица панели пересоздана, набор на месте
        self.dns.proc.send_signal.assert_not_called()

    def test_off_deletes_it(self):
        self.e._sync_dom_table(self.t, self.st())
        self.e._sync_dom_table(self.t, self.st(False))
        self.assertEqual(len(self.deleted()), 1)

    def test_pass_puts_it_before_dns(self):
        self.st()
        order = []
        with mock.patch.object(self.e, "_sync_dom_table", side_effect=lambda *a, **k: order.append("dom")), \
                mock.patch.object(self.e, "_sync_dns", side_effect=lambda *a, **k: order.append("dns")):
            self.o.reconcile(self.t)
        self.assertLess(order.index("dom"), order.index("dns"))

    def test_dns_writes_into_it_with_netlink(self):
        st = self.st()
        self.assertEqual(self.e.dns_domains(st, True)["set"] or [nftgen.DOM_TABLE, nftgen.DOM_SET],
                         [nftgen.DOM_TABLE, nftgen.DOM_SET])
        with open(os.path.join(ROOT, "app", "engine", "dns.py"), encoding="utf-8") as f:
            self.assertIn('"set_nl": True', f.read())

    def test_teardown_deletes_it(self):
        self.e.target = self.t
        with mock.patch.object(self.e, "_drop_hold"), mock.patch.object(self.e, "_clear_shaping"), \
                mock.patch.object(self.e, "_input_rule"):
            self.e.teardown()
        self.assertEqual(len(self.deleted()), 1)


class NetlinkBatchTest(unittest.TestCase):
    """app/nftset.py: пакет транзакции — BEGIN, add со сроком 1 с, delete, add со сроком, END; сообщения по PER_MSG адресов;
    ответ ждётся на каждое сообщение с элементами."""

    def test_layout(self):
        import struct as st
        from app import nftset
        items = [(f"10.0.{i // 256}.{i % 256}", 1800) for i in range(nftset.PER_MSG + 5)]
        data, want = nftset.batch("awgr_dom", "dom4", items)
        types, p = [], 0
        while p < len(data):
            ln, t, fl, seq, _pid = st.unpack_from("=IHHII", data, p)
            types.append((t, bool(fl & nftset.NLM_F_ACK)))
            p += ln
        new = (nftset.NFNL_SUBSYS_NFTABLES << 8) | nftset.NFT_MSG_NEWSETELEM
        dele = (nftset.NFNL_SUBSYS_NFTABLES << 8) | nftset.NFT_MSG_DELSETELEM
        self.assertEqual(types[0], (nftset.NFNL_MSG_BATCH_BEGIN, False))
        self.assertEqual(types[-1], (nftset.NFNL_MSG_BATCH_END, False))
        self.assertEqual([t for t, _a in types[1:-1]], [new, dele, new, new, dele, new])
        self.assertEqual(len(want), 6)
        self.assertTrue(all(a for _t, a in types[1:-1]))


# ------------------------------------------------- Л10.01 контейнер приложения AmneziaVPN после перезагрузки
from app import system  # noqa: E402


class FakeDocker:
    """Docker API: контейнеры {имя: {"policy", "running", "status", "started", "finished", "code", "ports"}} и журнал
    событий events — [(Id, действие, время в нс)] (`docker stop`/`kill` пишут «kill», падение — нет)."""

    def __init__(self, **cs):
        self.cs, self.calls, self.events, self.log_calls = cs, [], [], 0

    def get(self, path):
        if path == "/networks" or path.startswith("/containers/json"):
            return []
        name = path.split("/")[2]
        c = self.cs.get(name)
        if c is None:
            return None
        return {"Id": f"id-{name}",
                "HostConfig": {"RestartPolicy": {"Name": c["policy"], "MaximumRetryCount": c.get("max", 0)},
                               "PortBindings": {f"{p}/udp": [{"HostIp": "", "HostPort": str(p)}]
                                                for p in c.get("ports", ())}},
                "State": {"Running": c["running"], "Status": c["status"], "FinishedAt": c.get("finished", ""),
                          "StartedAt": c.get("started", ""), "ExitCode": c.get("code", 0)}}

    def log(self, path):
        import json
        import urllib.parse
        self.log_calls += 1
        q = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
        cid, since = json.loads(q["filters"][0])["container"][0], int(q["since"][0]) * 10 ** 9
        # как настоящий Docker (24–28, проверка У): только события между since и until, по фильтрам контейнера и действия
        until = int(q["until"][0]) * 10 ** 9 if "until" in q else 1 << 63
        return [{"id": i, "Action": a, "timeNano": ns} for i, a, ns in self.events
                if i == cid and a in json.loads(q["filters"][0])["event"] and since <= ns <= until]

    def stop_by_hand(self, name, at):
        """`docker stop`: событие «kill» и выход 137 (PID 1 контейнера приложения SIGTERM не слушает)."""
        self.events.append((f"id-{name}", "kill", int(at * 1e9)))

    def api(self, method, path, timeout=10, body=None):
        self.calls.append((method, path, body))
        name = path.split("/")[2].split("?")[0]
        if path.endswith("/update"):
            self.cs[name]["policy"] = body["RestartPolicy"]["Name"]
        elif path.endswith("/start"):
            self.cs[name].update(running=True, status="running")
        return {}


class AppAutostartTest(unittest.TestCase):
    """Контейнер приложения AmneziaVPN после перезагрузки поднимался раньше панели и без её правил — клиенты секунды шли
    напрямую. Панель выключает ему автозапуск Docker и запускает его сама, когда уже работает."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.d = FakeDocker(**{"amnezia-awg2": {"policy": "always", "running": True, "status": "running"}})
        for p in (mock.patch.object(system, "APP_AUTOSTART", os.path.join(d, "app-autostart.json")),
                  mock.patch.object(system, "docker_get", self.d.get),
                  mock.patch.object(system, "docker_api", self.d.api),
                  mock.patch.object(system, "docker_log", self.d.log),
                  mock.patch.dict(system._app_hand, clear=True),
                  mock.patch.dict(system._app_kicked, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        self.c = self.d.cs["amnezia-awg2"]

    def test_turned_off_once_and_again_if_the_app_puts_it_back(self):
        self.assertTrue(system.app_autostart_off("amnezia-awg2"))
        self.assertEqual(self.c["policy"], "no")
        self.assertEqual(system._app_saved(), {"amnezia-awg2": "always"})
        self.assertFalse(system.app_autostart_off("amnezia-awg2"))
        self.c["policy"] = "unless-stopped"                   # приложение пересоздало сервер со своей политикой
        self.assertTrue(system.app_autostart_off("amnezia-awg2"))
        self.assertEqual(system._app_saved(), {"amnezia-awg2": "unless-stopped"})

    def test_a_policy_of_no_from_the_user_is_left_alone(self):
        self.c["policy"] = "no"
        self.assertFalse(system.app_autostart_off("amnezia-awg2"))
        self.assertEqual(system._app_saved(), {})

    def test_put_back(self):
        self.c.update(policy="on-failure", max=5)
        system.app_autostart_off("amnezia-awg2")
        system.app_autostart_back()
        self.assertEqual(self.c["policy"], "on-failure")
        self.assertEqual(self.d.calls[-1][2], {"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 5}})
        self.assertFalse(os.path.exists(system.APP_AUTOSTART))

    def stopped(self, by_hand: bool, code=137):
        system.app_autostart_off("amnezia-awg2")
        now = time.time()
        stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".500000000Z"  # noqa: E731
        self.c.update(running=False, status="exited", code=code, started=stamp(now - 600), finished=stamp(now - 5))
        if by_hand:
            self.d.stop_by_hand("amnezia-awg2", now - 15)

    def test_started_after_a_reboot(self):
        self.stopped(by_hand=False, code=143)          # журнал событий Docker после перезагрузки пуст
        self.assertEqual(system.start_app_container(), "amnezia-awg2")
        self.assertTrue(self.c["running"])

    def test_stopped_by_hand_is_left(self):
        for code in (0, 137, 143):
            self.stopped(by_hand=True, code=code)
            self.assertIsNone(system.start_app_container(), code)

    def test_crash_while_the_panel_runs_is_restarted_not_too_often(self):
        self.stopped(by_hand=False, code=1)
        self.assertEqual(system.start_app_container(), "amnezia-awg2")
        self.c.update(running=False, status="exited")
        self.assertIsNone(system.start_app_container())          # не чаще APP_KICK_EVERY

    def test_discover_starts_it_first(self):
        with open(os.path.join(ROOT, "app", "system.py"), encoding="utf-8") as f:
            src = f.read()
        body = src[src.index("def discover()"):src.index("# ===", src.index("def discover()"))]
        self.assertLess(body.index("start_app_container("), body.index("find_amnezia_container()"))


class AppAutostartEngineTest(unittest.TestCase):
    """Движок: только для контейнера приложения (у своего контейнера и на хосте правила «до панели» ставит сам сервер);
    с «Вернуть всё напрямую» и при удалении панели — прежняя политика."""

    def run_it(self, kind="container", hold=None, on_stop="keep"):
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        t = mock.Mock(kind=kind)
        t.name = "amnezia-awg2"
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "_hold_path", return_value=hold), \
                mock.patch.object(system, "app_autostart_off", return_value=True) as off, \
                mock.patch.object(system, "app_autostart_back") as back:
            e._app_autostart(t, {"settings": {"on_stop": on_stop}})
        return off, back

    def test_app_container(self):
        off, back = self.run_it()
        off.assert_called_once_with("amnezia-awg2")
        back.assert_not_called()

    def test_own_container_and_host_untouched(self):
        for kw in ({"hold": "/opt/amnezia/awg/awgr-hold-awg0.nft"}, {"kind": "host"}):
            off, back = self.run_it(**kw)
            off.assert_not_called()
            back.assert_not_called()

    def test_restore_on_stop_puts_it_back(self):
        off, back = self.run_it(on_stop="restore")
        off.assert_not_called()
        back.assert_called_once()

    def test_teardown_puts_it_back(self):
        from tests import test_v121f
        o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.e.target = o.t
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(o.e, "_drop_hold"), \
                mock.patch.object(o.e, "_clear_shaping"), mock.patch.object(o.e, "_input_rule"), \
                mock.patch.object(system, "app_autostart_back") as back, \
                mock.patch.object(system, "gate_open") as gate:          # таблица ворот в сети хоста (О1) — не трогать
            o.e.teardown()
        back.assert_called_once()
        gate.assert_called_once_with(always=True)

    def test_installer_puts_it_back(self):
        """install.sh: при удалении панели и перед откатом на выпуск до 1.26.0 — прежняя политика (старая панель
        контейнер приложения сама не запускает)."""
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            src = f.read()
        un = src[src.index("\nuninstall() {"):src.index("\n}", src.index("\nuninstall() {"))]
        self.assertIn('app_autostart_back "$DIR"', un)
        head = src[:src.index("# Started from a pipe")]
        self.assertIn("app_autostart_back()", head)
        upd = src[src.index('if [ "$_update" = 1 ]; then'):src.index("_args=()")]
        self.assertIn('app_autostart_back "$_target"', upd)
        self.assertIn("1.26.0", upd)


# ------------------------------------------------- Л1.08 сети Docker сервера закрыты клиентам (галочка — открыть)
class DockerNetsTest(unittest.TestCase):
    """Клиент VPN заходил к «закрытым» службам контейнеров Docker сервера (порт не опубликован) по внутреннему адресу
    контейнера. Теперь сети Docker клиентам закрыты — кроме опубликованных портов и AmneziaDNS; галочка на «Сервере»
    открывает их, по умолчанию выключена."""

    NETS = {"nets": ["172.17.0.0/16", "172.29.172.0/24"], "dns": ["172.29.172.254"]}

    def fwd(self, docker):
        txt = nftgen.generate("awg0", {}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1280}],
                              {"rules": [], "default": "direct"}, {}, docker=docker)
        return txt, _chain(txt, "c_forward")

    def test_closed_except_published_ports_and_amnezia_dns(self):
        txt, fwd = self.fwd(self.NETS)
        self.assertIn("set dock4", txt)
        self.assertIn('iifname "awg0" ip daddr @dock4 ip daddr != { 172.29.172.254 } ct status & dnat == 0 reject', fwd)
        self.assertIn('ip daddr { 172.29.172.254 } th dport != 53 ct status & dnat == 0 reject', fwd)
        self.assertLess(fwd.index("@dock4"), fwd.index("meta mark"))            # раньше любых решений

    def test_open_when_visible_or_no_networks(self):
        for d in (None, {"nets": [], "dns": []}):
            txt, fwd = self.fwd(d)
            self.assertNotIn("dock4", txt)
        txt, fwd = self.fwd({**self.NETS, "open": True})          # галочка: не закрыты, набор — для c_docker (У6)
        self.assertNotIn("@dock4", fwd)
        self.assertNotIn("@dock4 return", txt)
        self.assertIn("chain c_docker", txt)

    def test_engine_setting_and_docker_list(self):
        e = Engine.__new__(Engine)
        e.tunnel_addr = lambda t: ("10.8.1.1", "10.8.1.0/24")
        st = {"settings": {}}
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(system, "docker_nets", return_value=(["172.17.0.0/16", "10.8.0.0/16"],
                                                                       ["172.29.172.254"])) as dn:
            got = e.docker_block(None, st)
            e.docker_block(None, st)
            self.assertEqual(dn.call_count, 1)                              # не каждый проход
            self.assertEqual(got, {"nets": ["172.17.0.0/16"], "dns": ["172.29.172.254"], "open": False})  # без сети клиентов
            # с галочкой сети открыты, но известны: опубликованный порт — к контейнеру, не в выход (У6)
            self.assertEqual(e.docker_block(None, {"settings": {"docker_visible": True}})["open"], True)

    def test_docker_list(self):
        nets = [{"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}, {"Subnet": "fd00::/64"}]}},
                {"IPAM": {"Config": None}}, {"IPAM": {"Config": [{"Subnet": "172.29.172.0/24"}]}}]
        cs = [{"Names": ["/amnezia-dns"], "NetworkSettings": {"Networks": {"amnezia-dns-net":
                                                                          {"IPAddress": "172.29.172.254"}}}},
              {"Names": ["/other"], "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.3"}}}}]
        with mock.patch.object(system, "docker_get", side_effect=lambda p: nets if p == "/networks" else cs):
            self.assertEqual(system.docker_nets(), (["172.17.0.0/16", "172.29.172.0/24"], ["172.29.172.254"]))

    @unittest.skipUnless(shutil.which("nft") and os.geteuid() == 0, "nft -c — только от root")
    def test_nft_accepts(self):
        txt, _ = self.fwd(self.NETS)
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(txt)
        self.addCleanup(os.unlink, f.name)
        p = subprocess.run(["nft", "-c", "-f", f.name], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_readmes(self):
        for name in ("README.md", "README.ru.md", "README.zh.md", "README.fa.md"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                self.assertIn("AmneziaDNS", f.read().split("168.63.129.16", 1)[1][:600], name)

    def test_setting_saved_and_restored(self):
        with open(os.path.join(ROOT, "app", "api", "backup.py"), encoding="utf-8") as f:
            self.assertIn('("panel_dns", "dom_filter", "docker_visible")', f.read())
        with open(os.path.join(ROOT, "app", "users.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"docker_visible": bool(s.get("docker_visible"))', src)
        # 1.27.0: галочка — у каждого протокола, одной проверкой полей протокола (users._section_patch, С10)
        self.assertIn('for k in ("panel_dns", "docker_visible", "client_to_client"):', src)


# ------------------------------------------------- Л6.03 «Найти» Chat ID по коду подтверждения
from tests import test_v122 as t122  # noqa: E402
from app.api import telegram as tgapi  # noqa: E402


class FindByCodeTest(unittest.TestCase):
    """«Найти» подставлял чат, который последним писал боту: посторонний между сообщением владельца и «Найти» получал
    управление панелью и копии с ключами. Теперь — только чат с сообщением, где код с экрана."""

    def setUp(self):
        t122.bot_setup(self, clients=True)
        for d in (tgapi._codes, tgapi._names):
            p = mock.patch.dict(d, clear=True)
            p.start()
            self.addCleanup(p.stop)

    def detect(self):
        with mock.patch.object(tgapi, "bot", self.bot):
            return tgapi.telegram_detect(t122.Req({"token": t122.TOKEN}))

    def err(self):
        with mock.patch.object(tgapi, "bot", self.bot):
            return t122.code(lambda: tgapi.telegram_detect(t122.Req({"token": t122.TOKEN})))

    def test_code_shape(self):
        cd = self.detect()["code"]
        self.assertRegex(cd, r"\AAWG-\d{6}\Z")

    def test_stranger_after_the_owner_is_not_taken(self):
        cd = self.detect()["code"]
        self.tg.updates = [t122.msg(cd, chat="1001", uid=1), t122.msg("hi", chat="6666", uid=2)]
        self.assertEqual(self.detect()["id"], "1001")

    def test_no_code_yet(self):
        self.detect()
        self.tg.updates = [t122.msg("hi", chat="6666", uid=1)]
        self.assertEqual(self.err(), (404, "err.tg_no_code"))

    def test_code_from_two_chats_takes_none(self):
        cd = self.detect()["code"]
        self.tg.updates = [t122.msg(cd, chat="1001", uid=1), t122.msg(cd.lower(), chat="6666", uid=2)]
        self.assertEqual(self.err(), (409, "err.tg_code_many"))
        self.assertIn("code", self.detect())                                # дальше — новый код

    def test_code_expires(self):
        cd = self.detect()["code"]
        bid = t122.TOKEN.split(":", 1)[0]
        tgapi._codes[bid] = (cd, time.time() - 1)
        self.tg.updates = [t122.msg(cd, chat="1001", uid=1)]
        self.assertNotEqual(self.detect().get("code"), cd)                  # просроченный — новый, не чат

    def test_group_from_any_member(self):
        cd = self.detect()["code"]
        u = t122.msg(cd, chat="-100500", uid=7)
        u["message"]["chat"].update(type="supergroup", title="Admins")
        self.tg.updates = [u]
        self.assertEqual(self.detect(), {"id": "-100500", "title": "Admins"})

    def test_fresh_gives_a_new_code(self):
        """Страница, которая кода ещё не показывала (открыли заново), получает новый — на экране всегда тот, что ждут."""
        cd = self.detect()["code"]
        with mock.patch.object(tgapi, "bot", self.bot):
            cd2 = tgapi.telegram_detect(t122.Req({"token": t122.TOKEN, "fresh": True}))["code"]
        self.assertRegex(cd2, r"\AAWG-\d{6}\Z")
        self.tg.updates = [t122.msg(cd, chat="1001", uid=1), t122.msg(cd2, chat="1002", uid=2)]
        self.assertEqual(self.detect()["id"], "1002")                       # прежний код больше не годится

    def test_browser_shows_the_code(self):
        with open(os.path.join(ROOT, "app", "static", "js", "settings.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn('th("tg.code_send"', js)
        self.assertIn("if (r.code)", js)
        self.assertIn("fresh: line.hidden", js)


# ------------------------------------------------- Л5.01 список состава отдельным заданием, syft по отпечатку
class ReleaseSbomTest(unittest.TestCase):
    """syft (чужая программа) скачивался по метке версии и запускался в задании draft — с ключом на запись выпуска,
    образов и подписью сборки. Теперь — отдельное задание только на чтение и образ syft по отпечатку."""

    @classmethod
    def setUpClass(cls):
        from tests.test_v117 import job
        with open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8") as f:
            cls.text = f.read()
        cls.draft, cls.sbom, cls.sign = (job(cls.text, n) for n in ("draft", "sbom", "sbom-sign"))

    def test_no_foreign_code_by_tag(self):
        wf = os.path.join(ROOT, ".github", "workflows")
        for n in os.listdir(wf):
            with open(os.path.join(wf, n), encoding="utf-8") as f:
                self.assertNotIn("anchore/sbom-action", f.read(), n)
        self.assertNotIn("syft", self.draft)
        self.assertNotIn("sbom-action", self.draft)
        self.assertNotIn("attest-sbom", self.draft)

    def test_sbom_job_reads_only(self):
        perms = re.search(r"\n    permissions:\n((?:      .*\n)+)", self.sbom).group(1)
        self.assertEqual(perms.split(), ["contents:", "read"])
        self.assertIn("needs: draft", self.sbom)
        self.assertRegex(self.sbom, r"SYFT: anchore/syft:v[\d.]+[\w-]*@sha256:[0-9a-f]{64}\n")
        run = re.search(r"docker run ([^\n]*)", self.sbom).group(1)
        for opt in ("-e ", "--env", "-v ", "--volume", "--mount", "--privileged", "--network host", "docker.sock"):
            self.assertNotIn(opt, run)
        self.assertIn("--cap-drop ALL", run)
        self.assertNotIn("GH_TOKEN", self.sbom)
        self.assertNotIn("github.token", self.sbom)
        self.assertNotIn("uses: actions/checkout", self.sbom)

    def test_signing_job_runs_no_foreign_code(self):
        for ref in re.findall(r"uses: (\S+)", self.sign):
            self.assertTrue(ref.startswith("actions/"), ref)
        self.assertNotIn("docker run", self.sign)
        self.assertNotIn("curl", self.sign)
        self.assertIn("needs.sbom.outputs.ok == '1'", self.sign)
        self.assertIn("gh release upload", self.sign)

    def test_checkout_leaves_no_key(self):
        for name in ("draft", "published"):
            from tests.test_v117 import job
            j = job(self.text, name)
            self.assertRegex(j, r"uses: actions/checkout@\w+  # v\d+\n        with:\n(?:          .*\n)*?"
                                r"          persist-credentials: false\n", name)

    def test_stale_lists_removed_on_refresh(self):
        self.assertIn('gh release delete-asset "$TAG" "$f" -y', self.draft)
        self.assertIn("ok: ${{ steps.scan.outputs.ok }}", self.sbom)
        for k in ("state", "tag", "repo", "panel", "server"):
            self.assertRegex(self.draft, rf"\n      {k}: \$\{{\{{ steps\.\w+\.outputs\.\w+ \}}\}}\n")


# ------------------------------------------------- Л9.06 возврат: сумма своего выпуска, предупреждение о Compose и buildx
from tests.test_v1106 import FetchCodeTest  # noqa: E402


class RollbackCheckTest(unittest.TestCase):
    """AWGR_SRC_URL=<выпуск этого проекта> сверяется с .sha256 рядом; возврат ниже 1.25.0 предупреждает, что старый
    установщик поставит Compose и buildx с GitHub без проверки — до того, как что-то изменилось."""
    setUp = FetchCodeTest.setUp
    write_api_json = FetchCodeTest.write_api_json
    ASSET, API = FetchCodeTest.ASSET, FetchCodeTest.API
    OWN = "https://github.com/O/R/releases/download/v{}/awg-router.tar.gz"

    def make_tgz(self, ver):
        import hashlib
        import tarfile
        src = os.path.join(self.tmp, "v" + ver, "awg-router")
        os.makedirs(os.path.join(src, "app"), exist_ok=True)
        with open(os.path.join(src, "marker"), "w") as f:
            f.write("ok")
        with open(os.path.join(src, "app", "version.py"), "w") as f:
            f.write(f'VERSION = "{ver}"\n')
        path = os.path.join(self.tmp, f"v{ver}.tgz")
        with tarfile.open(path, "w:gz") as t:
            t.add(src, arcname="awg-router")
        with open(path, "rb") as f:
            return path, hashlib.sha256(f.read()).hexdigest()

    def fetch(self, url, ver="1.24.0", sum=None, codes=""):
        import subprocess
        path, good = self.make_tgz(ver)
        dest = os.path.join(self.tmp, "dest")
        open(self.env["CURL_LOG"], "w").close()
        script = f'REPO=o/r; BRANCH=main; AWGR_SRC_URL="{url}"\n{self.func}\nfetch_code "{dest}"'
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", script], capture_output=True, text=True,
                           env={**self.env, "GOOD_TGZ": path, "CODES": codes, "SUM": sum or good})
        with open(self.env["CURL_LOG"]) as f:
            urls = f.read().split()
        return r.returncode, urls, os.path.exists(os.path.join(dest, "marker")), r.stdout + r.stderr

    def test_own_release_checked(self):
        url = self.OWN.format("1.24.0")
        rc, urls, ok, _ = self.fetch(url)
        self.assertEqual((rc, urls, ok), (0, [url, url + ".sha256"], True))

    def test_own_release_bad_sum_changes_nothing(self):
        url = self.OWN.format("1.24.0")
        rc, urls, ok, out = self.fetch(url, sum="0" * 64)
        self.assertEqual((urls, ok), ([url, url + ".sha256"], False))
        self.assertNotEqual(rc, 0)
        self.assertIn("Nothing was changed", out)
        self.assertNotIn("Compose", out)                                     # предупреждение — только о годном архиве
        rc, urls, ok, _ = self.fetch(url, codes=f"{url}.sha256=404")         # нет файла суммы — тоже стоп
        self.assertEqual((urls, ok), ([url, url + ".sha256"], False))
        self.assertNotEqual(rc, 0)

    def test_other_address_as_is(self):
        for url in ("https://example.org/awg-router.tar.gz",
                    "https://github.com/someone/fork/releases/download/v1.24.0/awg-router.tar.gz"):
            rc, urls, ok, _ = self.fetch(url, sum="0" * 64)
            self.assertEqual((rc, urls, ok), (0, [url], True), url)

    def test_warns_below_1_25(self):
        for ver, warn in (("1.24.0", True), ("1.21.0", True), ("1.25.0", False), ("1.25.1", False), ("1.26.0", False)):
            rc, _, ok, out = self.fetch(self.OWN.format(ver), ver)
            self.assertEqual((rc, ok), (0, True), ver)
            self.assertEqual("Docker Compose and buildx" in out, warn, ver)
            self.assertNotIn("Ctrl+C", out, ver)                            # не терминал — без паузы

    def test_latest_release_no_warning(self):
        """Обычное обновление (без AWGR_SRC_URL) — ни предупреждения, ни лишней проверки."""
        import subprocess
        path, good = self.make_tgz("1.24.0")
        script = f'REPO=o/r; BRANCH=main; AWGR_SRC_URL=""\n{self.func}\nfetch_code "{self.tmp}/d"'
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", script], capture_output=True, text=True,
                           env={**self.env, "GOOD_TGZ": path, "CODES": "", "SUM": good})
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("Compose", r.stdout + r.stderr)

    def test_readmes(self):
        for name, phrase in (("README.md", "checked against the `.sha256` next to it"),
                             ("README.ru.md", "сверяется с `.sha256` рядом с ним"),
                             ("README.zh.md", "按其旁边的 `.sha256` 检查"),
                             ("README.fa.md", "با <bdi>`.sha256`</bdi> کنار آن بررسی می‌شود")):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                text = f.read()
            self.assertIn(phrase, text, name)
            self.assertIn("1.25.0", text[text.index(phrase):text.index(phrase) + 400], name)


# ======================================================================== тесты области этапа 1 (раздел «Тесты»)
# Каждый — к защите, поломку которой не ловил ни один тест (проверено ломкой: на сломанной защите тест красный).
from app import nfqueue, sniproxy  # noqa: E402
from tests.test_v121 import FakeQueue, chromium, ipv4_udp  # noqa: E402
from tests.test_v112 import client_hello  # noqa: E402


def _sniffer(rules, client_policy=None, net="10.8.1.0/24"):
    import ipaddress
    s = sniproxy.Sniffer.__new__(sniproxy.Sniffer)
    s.stats = {"conns": 0, "active": 0, "matched": 0, "errors": 0, "no_name": 0, "by_list": {}}
    s.qflows, s.qdone, s.queue = {}, {}, FakeQueue()
    s.lists = {"dq": {"quic.test"}, "bl": {"listed.test"}}
    s.net = ipaddress.ip_network(net)
    s.bytes, s.buckets = {}, {}
    s.cfg = {"client_policy": client_policy or {},
             "quic": {"queue": 1, "pass": config.QUIC_PASS_MARK, "block": config.MARK_BLOCK},
             "policies": {"p_global": {"mark": 0, "rules": rules}, "p_1": {"rules": []}}}
    return s


def _client(s, peer="10.8.1.2", name="listed.test", dip="192.0.2.1"):
    """Одно перенаправленное соединение через Sniffer.client: (peek вызван, open_upstream вызван)."""
    import socket as so
    sock = mock.Mock()
    sock.getpeername.return_value = (peer, 5)
    sock.getsockname.return_value = ("10.8.1.1", 10443)
    sock.getsockopt.return_value = b"\x02\x00\x01\xbb" + so.inet_aton(dip) + bytes(8)
    peeked = []

    async def peek(sk, port):
        peeked.append(port)
        return b"x", name
    with mock.patch.object(sniproxy, "peek_name", peek), \
            mock.patch.object(s, "open_upstream", side_effect=OSError("stop")) as up:
        asyncio.run(s.client(sock))
    return bool(peeked), up.called


class SniBlockTest(unittest.TestCase):
    """Л2.15: решение «блок» (правило «Блокировать», резерв «блок», клиент не из настроек) не соединяется с сайтом —
    иначе сайт открывался бы напрямую с адреса сервера. Л2.14: соединения не из сети клиентов не обслуживаются."""

    def test_block_rule_never_connects(self):
        s = _sniffer([{"lists": ["bl"], "to": {"block": True}, "slot": 0}])
        self.assertEqual(_client(s), (True, False))
        self.assertEqual(_client(s, name="other.test"), (True, True))           # не из списка — как обычно

    def test_unknown_client_never_connects(self):
        s = _sniffer([], client_policy={"10.8.1.2": "p_gone"})
        self.assertEqual(_client(s), (True, False))

    def test_not_from_client_network(self):
        s = _sniffer([])
        self.assertEqual(_client(s, peer="192.0.2.50"), (False, False))
        self.assertEqual(s.stats["conns"], 0)


class SniPeekLimitsTest(unittest.TestCase):
    """Л2.21: ClientHello «длиной» больше PEEK_MAX не ждётся до конца (иначе один клиент держит память и соединение
    PEEK_TIMEOUT), имя длиннее 253 знаков — не имя сайта."""

    def test_huge_hello_not_waited_for(self):
        hs = b"\x01" + (sniproxy.PEEK_MAX + 10).to_bytes(3, "big") + bytes(100)
        rec = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
        self.assertIsNone(sniproxy.tls_sni(rec))
        hs = b"\x01" + (sniproxy.PEEK_MAX - 100).to_bytes(3, "big") + bytes(100)
        self.assertIs(sniproxy.tls_sni(b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs), False)   # ждать можно

    def test_name_longer_than_253(self):
        n253 = ".".join(["x" * 63] * 3) + "." + "y" * 61
        self.assertEqual(len(n253), 253)
        self.assertEqual(sniproxy.tls_sni(client_hello(n253)), n253)
        self.assertIsNone(sniproxy.tls_sni(client_hello(n253 + "y")))


class QuicDecisionTest(unittest.TestCase):
    """Л2.13: решение по QUIC живёт QUIC_DONE_TTL — истёкшее не достаётся новому соединению с теми же адресами и
    портами. Л2.23: правило без своей метки QUIC — блок, не «пропустить». Л2.20: фрагмент IP — не пакет UDP."""

    def run_packets(self, s, packets, client="10.8.1.2"):
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)

        async def go():
            for i, d in enumerate(packets):
                s.on_packet(i + 1, ipv4_udp(client, 50000, "8.8.8.8", 443, d), config.MARK_BLOCK, config.QUIC_PASS_MARK)
            await asyncio.sleep(sniproxy.QUIC_HOLD + 0.05)
        loop.run_until_complete(go())
        return s.queue.verdicts

    def test_expired_decision_not_reused(self):
        s = _sniffer([{"lists": ["dq"], "to": {"mark": 0}, "qmark": 0x2005}])
        five = ("10.8.1.2", 50000, "8.8.8.8", 443)
        s.qdone[five] = (config.QUIC_PASS_MARK, time.monotonic() - 1)         # «пропустить» прошлого соединения
        self.assertEqual(self.run_packets(s, chromium()), [(1, True, 0x2005), (2, True, 0x2005)])
        s.qdone[five] = (config.QUIC_PASS_MARK, time.monotonic() + 30)        # в пределах срока — то же решение
        s.queue.verdicts.clear()
        self.assertEqual(self.run_packets(s, chromium()[:1]), [(1, True, config.QUIC_PASS_MARK)])

    def test_rule_without_quic_mark_blocks(self):
        s = _sniffer([{"lists": ["dq"], "to": {"mark": 0}}])
        self.assertEqual(s.quic_mark("10.8.1.2", "quic.test"), config.MARK_BLOCK)
        self.assertEqual(s.quic_mark("10.8.1.2", "other.test"), config.QUIC_PASS_MARK)

    def test_fragment_is_not_udp(self):
        whole = ipv4_udp("10.8.1.2", 50000, "8.8.8.8", 443, chromium()[0])
        self.assertIsNotNone(nfqueue.udp_of(whole))
        for frag in (0x2000, 0x0001, 0x2010):                    # «ещё фрагменты»; смещение; оба
            p = bytearray(whole)
            p[6:8] = frag.to_bytes(2, "big")
            self.assertIsNone(nfqueue.udp_of(bytes(p)), hex(frag))


class QuicAssemblerLimitsTest(unittest.TestCase):
    """Л2.19 (короткая часть): поток CRYPTO не ClientHello — не Initial; кусок за HELLO_MAX не собирается; ClientHello
    «длиной» больше HELLO_MAX — отказ, а не ожидание."""

    def test_not_client_hello(self):
        a = quic.Assembler()
        a.add([(0, b"\x02\x00\x00\x10" + bytes(16))])                        # ServerHello
        with self.assertRaises(quic.NotInitial):
            a.hello()

    def test_piece_past_hello_max_ignored(self):
        a = quic.Assembler()
        a.add([(quic.HELLO_MAX - 10, bytes(20)), (0, b"\x01\x00\x00\x08" + bytes(4))])
        self.assertEqual(list(a.parts), [0])

    def test_declared_length_past_hello_max(self):
        a = quic.Assembler()
        a.add([(0, b"\x01" + quic.HELLO_MAX.to_bytes(3, "big") + bytes(8))])
        with self.assertRaises(quic.NotInitial):
            a.hello()


class SniTargetsTest(unittest.TestCase):
    """Л2.24: выход SOCKS5, у адреса «Подключаться с адреса» которого нет номера, — блок, а не подключение с адреса
    системы. Л2.22: настройки посредника (пароли прокси) — только для root."""

    def test_socks_exit_without_address_number_blocks(self):
        from app.engine import Engine
        e = Engine.__new__(Engine)
        u = {"id": "u1", "num": 3, "config": "socks5://bob:pw@198.51.100.20:1080"}
        e.rt = {}
        e.parsed = lambda x: SimpleNamespace(kind="socks5", socks={"host": "198.51.100.20", "port": 1080,
                                                                   "user": "bob", "password": "pw"})
        e.resolve = lambda out, st: 3
        st = {"upstreams": [u]}
        with mock.patch.object(Engine, "exit_mark", side_effect=KeyError("addr")):
            self.assertEqual(Engine._sni_target(e, st, "up:u1"), {"block": True})
        with mock.patch.object(Engine, "exit_mark", return_value=0x2101):
            self.assertEqual(Engine._sni_target(e, st, "up:u1")["socks"]["mark"], 0x2101)

    def test_config_root_only(self):
        h = HandlerCannotStartTest("test_alive_but_never_reached_its_loop")
        h.setUp()
        self.addCleanup(h.doCleanups)
        h.run_pass()
        self.assertEqual(os.stat(h.sni_mod.SNI_CONF).st_mode & 0o777, 0o600)


# ------------------------------------------------- тесты области: DNS на сервере и «фильтр по DNS»
from app import dnsaddr  # noqa: E402
from tests.test_v115 import a_reply, q_msg  # noqa: E402


def _dns_proxy(**over):
    import json as _json
    d = tempfile.mkdtemp()
    conf = os.path.join(d, "dns.json")
    cfg = {"listen": "10.8.1.1", "port": 53, "clients": "10.8.1.0/24", "upstreams": ["1.1.1.1"], "encrypt": "plain",
           "default": {"mark": 0, "tcp": False}, "routes": {}, **over}
    with open(conf, "w") as f:
        _json.dump(cfg, f)
    return dnsproxy.Proxy(conf), conf


class DnsAskTest(unittest.TestCase):
    """Л2.11: общий сервер DNS = адрес самого DNS на сервере не спрашивается (один запрос рождал бы сотни). Л2.07: ответ с
    чужим номером или на другой вопрос не принимается (подложный ответ по UDP)."""

    def ask(self, p, server, reply_of=None):
        sent = []

        async def udp(out, srv, mark):
            sent.append(srv)
            return (reply_of or (lambda o: a_reply(o, ["203.0.113.5"])))(out)
        p._udp = udp
        m = q_msg("ya.ru")
        return asyncio.run(p._ask(m, dnsproxy.parse_query(m), 0, False, (), server)), sent

    def test_own_address_never_asked(self):
        p, _ = _dns_proxy(upstreams=["10.8.1.1", "1.1.1.1"])
        self.assertEqual(p.self_addr, "10.8.1.1")
        self.assertEqual(self.ask(p, "10.8.1.1"), (None, []))
        r, sent = self.ask(p, "1.1.1.1")
        self.assertEqual(sent, ["1.1.1.1"])
        self.assertIsNotNone(r)

    def test_reply_must_match_id_and_question(self):
        import struct
        p, _ = _dns_proxy()
        other_id = lambda o: a_reply(struct.pack("!H", struct.unpack("!H", o[:2])[0] ^ 1) + o[2:], ["203.0.113.5"])  # noqa: E731
        self.assertIsNone(self.ask(p, "1.1.1.1", other_id)[0])
        other_q = lambda o: a_reply(o[:2] + q_msg("evil.test")[2:], ["203.0.113.5"])                                # noqa: E731
        self.assertIsNone(self.ask(p, "1.1.1.1", other_q)[0])
        self.assertIsNotNone(self.ask(p, "1.1.1.1")[0])


class DnsCacheKeyTest(unittest.TestCase):
    """Л2.09: ответ на запрос без рекурсии (RD) и ответ одного пути не достаются из памяти другим. Л2.17: после смены
    серверов DNS память ответов очищается."""

    def resolve(self, p, msgs_routes):
        asked = []

        async def forward(query, q, mark, tcp, servers=()):
            asked.append(mark)
            return a_reply(query, ["203.0.113.%d" % (len(asked))])
        p.forward = forward

        async def go():
            return [await p._resolve(m, dnsproxy.parse_query(m), r) for m, r in msgs_routes]
        return asyncio.run(go()), asked

    def test_no_recursion_kept_apart(self):
        p, _ = _dns_proxy()
        rd = q_msg("ya.ru")
        no_rd = rd[:2] + b"\x00\x00" + rd[4:]
        _, asked = self.resolve(p, [(rd, {"mark": 0}), (no_rd, {"mark": 0}), (rd, {"mark": 0})])
        self.assertEqual(len(asked), 2)                                    # третий — из памяти, второй — нет

    def test_paths_kept_apart(self):
        p, _ = _dns_proxy()
        p.is_direct = lambda mark: False
        m = q_msg("ya.ru")
        _, asked = self.resolve(p, [(m, {"mark": 0}), (m, {"mark": 0x1000}), (m, {"mark": 0x1000})])
        self.assertEqual(asked, [0, 0x1000])

    def test_new_servers_clear_the_cache(self):
        import json as _json
        p, conf = _dns_proxy()
        self.resolve(p, [(q_msg("ya.ru"), {"mark": 0})])
        self.assertTrue(p.cache)
        with open(conf) as f:
            cfg = _json.load(f)
        p.load()                                                           # те же серверы — память на месте
        self.assertTrue(p.cache)
        cfg["upstreams"] = ["9.9.9.9"]
        with open(conf, "w") as f:
            _json.dump(cfg, f)
        p.load()
        self.assertEqual(p.cache, {})


class DnsInputTest(unittest.TestCase):
    """Л2.18: запрос с несколькими вопросами не принимается. Л2.16: запись своего DNS с пробелом в пути или длиннее 200
    знаков отвергается."""

    def test_one_question_only(self):
        import struct
        m = q_msg("ya.ru")
        self.assertIsNotNone(dnsproxy.parse_query(m))
        two = m[:4] + struct.pack("!H", 2) + m[6:] + m[12:]
        self.assertIsNone(dnsproxy.parse_query(two))

    def test_bad_entries(self):
        self.assertEqual(dnsaddr.parse("https://dns.test/dns-query")["path"], "/dns-query")
        self.assertEqual(len(dnsaddr.parse("https://dns.test/" + "a" * 180)["path"]), 181)       # до 200 знаков — можно
        for raw in ("https://dns.test/dns query", "https://dns.test/" + "a" * 190):
            with self.assertRaises(dnsaddr.DnsAddrError, msg=raw):
                dnsaddr.parse(raw)


class DomFilterNeedsDnsTest(unittest.TestCase):
    """Л2.08: «фильтр по DNS» выключается, пока DNS на сервере не работает: иначе перехватывать по набору было бы нечем —
    набор не пополняется, и сайты из правил по доменам шли бы мимо посредника."""

    def test_off_while_dns_is_down(self):
        from app.engine import Engine
        e = Engine.__new__(Engine)
        e.dom_filter = lambda st: True
        for state, on in (("on", True), ("starting", False), ("error", False), (None, False)):
            e.dns_state = {"state": state} if state else None
            self.assertEqual(e.dom_filter_on({}), on, state)


# ------------------------------------------------- тесты области: адреса сервера («Напрямую — адрес»)
class AddrPathCheckTest(unittest.TestCase):
    """Л1.04: исходящий адрес «работает» только после проверки своим путём (метка адреса из сети сервера AWG): проверка
    сокетом, привязанным к адресу, — ещё «проверяется»; своим путём сайт увидел другой адрес — «не работает». Иначе
    «Напрямую — адрес» уходил бы с основного адреса сервера (Docker без host_ipv4, чужой NAT раньше нашего)."""

    def engine(self, res_bind, res_path):
        from tests.test_v125 import AuditFixesTest
        e = AuditFixesTest._engine(self)
        e.public_v4 = "203.0.113.5"
        e._wan = lambda: {"dev": "eth0", "gw": "203.0.113.1", "src": "203.0.113.5"}
        e._host_v4 = lambda: {"203.0.113.5": {"dev": "eth0", "label": "eth0"},
                              "198.51.100.7": {"dev": "eth0", "label": "eth0:awgr"}}
        e._addr_probe = lambda ip, k=None: dict(res_path if k else res_bind)
        e._addr_rec_cache = {"slots": {}, "ours": {}, "ever": [], "last": {}}   # не data/addrs.json других тестов
        e._addr_save = lambda: None
        return e

    def two_rounds(self, e):
        st = {"settings": {"out_hosts": ["198.51.100.7"]}, "upstreams": []}
        with mock.patch.object(config, "DRY_RUN", False):
            e._addr_tick(st)
            first = e.addr_state("198.51.100.7")
            e._addr_live = {1: {"ip": "198.51.100.7"}}
            e._addr_rt["198.51.100.7"]["at"] = 0
            e._addr_tick(st)
        return first, e.addr_state("198.51.100.7")

    def test_socket_check_alone_is_not_working(self):
        ok = {"ok": True, "ip": "198.51.100.7", "cc": "DE"}
        self.assertEqual(self.two_rounds(self.engine(ok, ok)), ("checking", "ok"))

    def test_other_address_by_its_path_is_not_working(self):
        e = self.engine({"ok": True, "ip": "198.51.100.7", "cc": "DE"}, {"ok": True, "ip": "203.0.113.5", "cc": "DE"})
        first, second = self.two_rounds(e)
        self.assertEqual(first, "checking")
        self.assertEqual(second, "bad")                       # ни разу не работал — убран из системы до «Сохранить»
        self.assertEqual(getattr(e._addr_rt["198.51.100.7"]["error"], "key", None), "addr.path")


class AddrRoutesTest(unittest.TestCase):
    """Л1.02 (короткая часть): у каждого номера адреса в его таблице — unreachable (адрес пропал — пакеты отбрасываются,
    а не уходят основной таблицей с адреса системы); «живые» (их Engine.resolve отдаёт как адрес) — только пути, чей
    маршрут встал."""

    def test_unreachable_and_only_live_paths(self):
        import subprocess
        from app.engine import Engine
        e = Engine.__new__(Engine)
        e.addr_slots = lambda st: {"198.51.100.7": 1, "198.51.100.8": 2}
        e._wan = lambda: {"dev": "eth0", "gw": "203.0.113.1", "src": "203.0.113.5"}
        e._host_v4 = lambda: {"198.51.100.7": {"dev": "eth0"}, "198.51.100.8": {"dev": "eth0"}}
        e._ip_rules = lambda t: []
        e.addrs_wake = lambda: None
        cmds = []

        def ns(cmd, **kw):
            cmds.append(cmd)
            bad = cmd[:4] == ["ip", "route", "replace", "default"] and "198.51.100.8" in cmd
            return subprocess.CompletedProcess(cmd, 2 if bad else 0, "", "RTNETLINK answers: Network is unreachable")
        t = mock.Mock(kind="host", key="host")
        t.ns.side_effect = ns
        e._addr_pass(t, {})
        for k in (1, 2):
            self.assertIn(["ip", "route", "replace", "unreachable", "default", "metric", "4096", "table",
                           str(config.ADDR_TABLE_BASE + k)], cmds, k)
        self.assertEqual(set(e._addr_live), {1})


class AddrQuicAndBalanceRulesetTest(unittest.TestCase):
    """Л1.03: соединение посредника по правилу «Напрямую — адрес» без пути — отказ, а не адрес сервера (oq_aK);
    балансировка берёт только запущенные выходы (метка остановленного выхода ушла бы основной таблицей)."""

    def test_proxy_chain_of_address_without_path(self):
        from app import nftgen
        A = "198.51.100.7"
        g = {"rules": [], "default": nftgen.Addr(A, 3), "domain": [(["d"], "direct")]}
        txt = nftgen.generate("awg0", {}, [], g, {}, 10443, addrs={})
        self.assertIn("chain oq_a3 {\n\t\treject with tcp reset\n\t}", txt)
        txt = nftgen.generate("awg0", {}, [], g, {}, 10443, addrs={3: {"ip": A, "dev": "eth0", "gw": "", "nat": "snat"}})
        self.assertIn(f"chain oq_a3 {{\n\t\tmeta mark set {nftgen.addr_mark(3):#x} accept", txt)

    def test_balance_only_running_exits(self):
        from app import nftgen
        S = nftgen.Sticky
        ups = [{"num": 1, "snat": "10.0.0.2", "mtu": 1280}]                      # выход 2 остановлен
        txt = nftgen.generate("awg0", {}, ups, {"rules": [], "default": S(1), "domain": [(["d"], "up:x")]}, {}, 10443,
                              {1, 2})
        self.assertNotIn("chain ob_u2", txt)
        self.assertNotIn("chain oqb_u2", txt)
        self.assertIn("ct mark { 0x2001 } meta mark set ct mark accept", txt)
        self.assertNotIn("0x2002", txt)


class ConnectionDropsTest(unittest.TestCase):
    """Л1.01: после ручной смены пути проход движка обрывает открытые соединения клиентов, у которых он сменился
    (ctflush.py в сети сервера AWG, после новых правил): иначе решение QUIC «напрямую», принятое до смены, жило бы и
    после неё. Смена одних правил по доменам — IP клиента в "quic"."""

    def test_reconcile_runs_ctflush_after_new_rules(self):
        import copy
        import json as _json
        from tests.test_v121f import ReconcileOrderTest
        from app.engine import routes as routes_mod
        o = ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        e = o.e
        o.reconcile(o.t)
        old = e.store.snapshot()
        e.clients = [{"ip": "10.8.1.2", "public_key": "k" * 43 + "="}]
        e.store.mutate(lambda st: st["routing"].update(default="direct"))
        self.assertTrue(e.note_change(old, copy.deepcopy(e.store.snapshot())))
        o.t.ns.reset_mock()
        o.reconcile(o.t)
        calls = [c for c in o.t.ns.call_args_list]
        flush = [i for i, c in enumerate(calls) if c.args[0][-1:] == [routes_mod.CTFLUSH]]
        self.assertEqual(len(flush), 1)
        nft = [i for i, c in enumerate(calls) if c.args[0][:2] == ["nft", "-f"]]
        self.assertTrue(nft and nft[0] < flush[0])                   # после новых правил
        job = _json.loads(calls[flush[0]].kwargs["input"])
        self.assertEqual(list(job["clients"]), ["10.8.1.2"])
        o.t.ns.reset_mock()
        o.reconcile(o.t)                                             # без новой смены — ничего
        self.assertFalse([c for c in o.t.ns.call_args_list if c.args[0][-1:] == [routes_mod.CTFLUSH]])

    def test_domain_rules_change_marks_quic(self):
        import json as _json
        from app.engine import Engine
        e = Engine.__new__(Engine)
        e._cidrs = lambda lid: []
        t = mock.Mock()
        t.ns.return_value = SimpleNamespace(stdout="0 deleted", stderr="")
        for old_d, new_d, want in (([[["d"], "up:u1"]], [], ["10.8.1.2"]), ([[["d"], "up:u1"]], [[["d"], "up:u1"]], [])):
            e._drops = {"10.8.1.2": {"old": {"rules": [], "default": "direct", "drules": old_d},
                                     "new": {"rules": [], "default": "up:u1", "drules": new_d}}}
            with mock.patch.object(config, "DRY_RUN", False):
                e._run_drops(t, {})
            self.assertEqual(_json.loads(t.ns.call_args.kwargs["input"])["quic"], want)


# ------------------------------------------------- тесты области: выходы и запросы панели через выход
from app import probe, tgreq  # noqa: E402


class _FakeSock:
    """socket.socket, который записывает метку, адрес отправителя и соединение (Л3.01, Л3.07, Л3.02)."""
    log: list = []

    def __init__(self, *a, **kw):
        self.opts, self.bound, self.peer, self.sent = [], None, None, b""

    def setsockopt(self, level, opt, value):
        self.opts.append((level, opt, value))
        _FakeSock.log.append(("opt", opt, value))

    def bind(self, addr):
        self.bound = addr
        _FakeSock.log.append(("bind", addr))

    def connect(self, addr):
        self.peer = addr
        _FakeSock.log.append(("connect", addr))

    def settimeout(self, t):
        pass

    def send(self, b):
        self.sent = b
        return len(b)

    def recv(self, n):                                   # ответ DNS на присланный запрос: одна запись A
        import struct
        q = self.sent
        return q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + \
            struct.pack(">HHIH", 1, 1, 60, 4) + bytes([149, 154, 167, 220])

    def close(self):
        pass


class PanelRequestsViaExitTest(unittest.TestCase):
    """Л3.01: запросы самой панели через выход (бот Telegram, скачивание списков, проверка имени) — с меткой выхода на
    каждом сокете, имя ищется тоже через выход (а не резолвером сервера), оборванный ответ — ошибка, а не целый
    список."""

    def setUp(self):
        _FakeSock.log = []
        p = mock.patch.object(tgreq.socket, "socket", _FakeSock)
        p.start()
        self.addCleanup(p.stop)

    def test_name_through_the_exit(self):
        with mock.patch.object(tgreq.socket, "getaddrinfo", side_effect=AssertionError("резолвер сервера")):
            self.assertEqual(tgreq.resolve("api.telegram.org", 0x2001), ["149.154.167.220"])
        self.assertIn(("opt", tgreq.SO_MARK, 0x2001), _FakeSock.log)
        self.assertIn(("connect", ("1.1.1.1", 53)), _FakeSock.log)
        with mock.patch.object(tgreq.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("149.154.167.221", 443))]):
            self.assertEqual(tgreq.resolve("api.telegram.org", 0), ["149.154.167.221"])     # напрямую — как раньше

    def test_every_socket_marked(self):
        for mark in (0x2001, 0x2101):
            s = tgreq._sock(mark, 1)
            self.assertEqual(s.opts, [(tgreq.socket.SOL_SOCKET, tgreq.SO_MARK, mark)])
        self.assertEqual(tgreq._sock(0, 1).opts, [])

    def test_cut_short_answer_is_an_error(self):
        class Resp:
            status = 200

            def __init__(self, n):
                self.n = n

            def read(self, *a):
                return b"x" * self.n

            def getheader(self, k, d=None):
                return {"Content-Length": "100"}.get(k, d)

        class Conn:
            n = 50

            def __init__(self, *a, **kw):
                pass

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                return Resp(Conn.n)

            def close(self):
                pass
        with mock.patch.object(tgreq, "MarkedHTTPS", Conn):
            with self.assertRaises(OSError):
                tgreq.request(0x2001, "https://example.org/list.txt", None, "", 5, method="GET")
            Conn.n = 100
            self.assertEqual(tgreq.request(0x2001, "https://example.org/list.txt", None, "", 5, method="GET")[0], 200)


class ExitProbeSocketTest(unittest.TestCase):
    """Л3.02, Л3.07: «Проверить» у выхода — с меткой выхода (иначе показан адрес самого сервера); проверка адреса (--src)
    — с сокетом, привязанным к этому адресу."""

    def test_mark_and_source(self):
        _FakeSock.log = []
        with mock.patch.object(probe.socket, "socket", _FakeSock), \
                mock.patch.object(probe.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("1.1.1.1", 443))]), \
                mock.patch.object(probe, "MARK", 0x2001), mock.patch.object(probe, "SRC", "198.51.100.7"):
            s, addr = probe.sock("1.1.1.1", 443)
        self.assertEqual(s.opts, [(probe.socket.SOL_SOCKET, probe.SO_MARK, 0x2001)])
        self.assertEqual(s.bound, ("198.51.100.7", 0))
        self.assertLess(_FakeSock.log.index(("bind", ("198.51.100.7", 0))), _FakeSock.log.index(("connect", addr)))


class ExitHealthTest(unittest.TestCase):
    """Л3.07: здоровье выходов. AWG — «работает», пока рукопожатие моложе rekey_after + 70 с (между сменами ключей
    здоровый выход не моргает на резерв); SOCKS5 сразу после запуска — «подключается» (блок), а не «не отвечает»
    (резерв, с «Напрямую» — мимо выхода); проверка SOCKS5 — из сети сервера AWG и с меткой адреса «Подключаться с
    адреса», как сам hev."""

    def awg_state(self, age):
        from tests.test_v121f import StartingExitTest
        e, st, r = StartingExitTest.eng(self, "up", True)
        e._fake, e.event = None, lambda *a, **kw: None
        e.parsed = lambda u: mock.Mock(kind="awg", rekey_after=120)
        hs = int(time.time() - age)
        t = mock.Mock()
        t.ns.return_value = mock.Mock(returncode=0, stdout=f"PRIV\tPUB\t0\toff\n"
                                                         f"PEER\t(none)\t198.51.100.1:51820\t0.0.0.0/0\t{hs}\t1\t1\toff\n")
        with mock.patch.object(config, "DRY_RUN", False):
            e._update_health(t, st)
        return e.health["u1"]["state"]

    def test_awg_threshold(self):
        self.assertEqual(self.awg_state(150), "up")                  # 120 < 150 < 190
        self.assertNotEqual(self.awg_state(200), "up")

    def socks_engine(self):
        e = Engine.__new__(Engine)
        e.health, e._socks_res, e._socks_busy, e._parsed = {}, {}, set(), {}
        e.events, e.trigger = [], lambda: None
        e.event = lambda level, msg: e.events.append((level, msg.key))
        u = {"id": "u1", "name": "P", "config": "socks5://198.51.100.9:1080"}
        r = UpRT(3, "h", "k")
        r.socks_ip, r.mark = "198.51.100.9", 0x2101
        return e, u, r

    def test_socks_just_started_is_connecting(self):
        e, u, r = self.socks_engine()
        e._socks_busy.add("u1")                                       # проверка ещё идёт, ответа нет
        r.started = time.time()
        with mock.patch.object(config, "DRY_RUN", False):
            e._socks_health(None, u, r, time.time(), links={r.iface: {}})
        self.assertEqual(e.health["u1"]["state"], "connecting")

    def test_socks_check_from_server_network_with_mark(self):
        e, u, r = self.socks_engine()
        seen = []
        t = object()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels.threading, "Thread", _NowThread), \
                mock.patch.object(socks, "check_in", lambda tg, conf, ip: seen.append((tg, conf.get("mark"), ip)) or
                                  {"ok": True, "ms": 5, "at": time.time(), "error": None}), \
                mock.patch.object(socks, "check", side_effect=AssertionError("из сети панели")):
            e._socks_health(t, u, r, time.time(), links={r.iface: {}})
        self.assertEqual(seen, [(t, 0x2101, "198.51.100.9")])


class ExitTunnelMarkTest(unittest.TestCase):
    """Л3.07: туннель выхода AWG подключается с адреса «Подключаться с адреса» (FwMark в его настройках), и смена этого
    адреса перезапускает туннель (метка — в отпечатке)."""

    def test_fwmark_in_started_tunnel(self):
        from app import awgconf
        from tests.test_v121f import UP
        e = Engine.__new__(Engine)
        e.rt, e.event = {}, lambda *a, **kw: None
        e.exit_engine = lambda: "go"
        got = []
        e._setconf = lambda t, ifn, conf: got.append(conf)
        t = mock.Mock(key="k")
        t.ns.return_value = mock.Mock(returncode=0, stdout="", stderr="")
        u = {"id": "u1", "num": 1, "name": "NL", "config": UP}
        with mock.patch.object(config, "DRY_RUN", True):
            e._start_up(t, "u1", u, awgconf.parse_upstream(UP), "h", mark=0x2101)
        self.assertTrue(got)
        self.assertIn("FwMark = 0x2101", got[0])

    def test_new_address_restarts_the_tunnel(self):
        from tests.test_v121f import ReconcileOrderTest
        o = ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.reconcile(o.t)
        o.reconcile(o.t)
        self.assertEqual([x for x in o.log if x[0] == "tunnel"], [("tunnel", 1)])     # без смены — не перезапуск
        with mock.patch.object(o.e, "exit_mark", return_value=0x2101):
            o.reconcile(o.t)
        self.assertEqual([x for x in o.log if x[0] == "tunnel"], [("tunnel", 1), ("tunnel", 1)])


class ExitSmallGuardsTest(unittest.TestCase):
    """Л3.02 (короткая часть): новый выход без резерва в запросе — резерв «Блок» (решение владельца 2026-11-21), а не
    «Напрямую»; выход, который падает в первые FLAP_SECS после запуска, — неудачный запуск с паузой, а не перезапуск
    каждый проход."""

    def test_new_exit_fallback_is_block(self):
        from tests.test_v122 import Req as R
        uid = exits.add_upstream(R({"name": "FB", "config": "socks5://198.51.100.30:1080"}))["id"]
        self.addCleanup(exits.del_upstream, R({"replace": "direct"}), uid)
        u = next(x for x in panel.store.snapshot()["upstreams"] if x["id"] == uid)
        self.assertEqual(u["fallback"], "block")

    def test_flap_is_a_failed_start(self):
        from tests.test_v121f import ReconcileOrderTest
        o = ReconcileOrderTest("test_pass_sets_ip_rules")
        o.setUp()
        self.addCleanup(o.doCleanups)
        o.reconcile(o.t)
        r = o.e.rt["u1"]
        r.proc = mock.Mock(poll=lambda: 1)                          # умер через секунду после запуска
        o.reconcile(o.t)
        self.assertIn("u1", o.e._up_fail)                            # пауза перед новой попыткой
        o.reconcile(o.t)
        self.assertEqual(len([x for x in o.log if x[0] == "tunnel"]), 1)      # в паузе — не перезапуск каждый проход


# ------------------------------------------------- тесты области: списки сетей и доменов в правилах
class ListsIntoRulesTest(unittest.TestCase):
    """Л8.06: новое содержимое списка сетей попадает в правила (кэш строк следит за сменой файла); сети шире /8 из
    скачанных списков (страна, ссылка) отбрасываются — испорченная строка «0.0.0.0/1» увела бы полинтернета;
    пустой ответ ссылки списка доменов — ошибка, а не «доменов нет»."""

    def test_new_content_reaches_the_rules(self):
        e = Engine.__new__(Engine)
        e._list_cache = {}
        p = lists.path_for("l_cache_t")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        self.addCleanup(lambda: os.path.exists(p) and os.remove(p))
        with open(p, "w") as f:
            f.write("198.51.100.0/24\n")
        self.assertEqual(e._cidrs("l_cache_t"), ["198.51.100.0/24"])
        with open(p, "w") as f:
            f.write("203.0.113.0/24\n")
        os.utime(p, (time.time() + 5, time.time() + 5))
        self.assertEqual(e._cidrs("l_cache_t"), ["203.0.113.0/24"])

    def test_wide_networks_dropped(self):
        text = "0.0.0.0/1\n10.0.0.0/7\n5.0.0.0/8\n198.51.100.0/24\n"
        with mock.patch.object(lists, "_fetch", return_value=text):
            for lst in ({"kind": "country", "source": "nl"}, {"kind": "url", "source": "https://example.org/n.txt"}):
                got = [str(n) for n in lists.fetch_list(lst).cidrs()]
                self.assertEqual(got, ["5.0.0.0/8", "198.51.100.0/24"], lst["kind"])

    def test_empty_link_answer_is_an_error(self):
        with mock.patch.object(lists, "_fetch", return_value="\n"):
            found, errors = lists.fetch_domains({"source": "example.com\nhttps://example.org/d.txt"})
        self.assertEqual(found, ["example.com"])
        self.assertEqual(len(errors), 1)
        self.assertIn("empty", errors[0])


if __name__ == "__main__":
    unittest.main()
