"""1.27.0, решения Ч, часть 7б: вкладки, слова, Telegram.

1. «Сервер» после «Сохранить» и при опросе: «запускается» вместо застывшего «не работает», «не найден» сразу после смены
   процесса — «спросить ещё» (Ч2б2.13, Ч2б2.16, Ч2а3.05), поля закрыты, пока сохраняется (Ч2б2.04), модуль ядра и смена
   движка набранного не стирают (Ч2б2.02).
2. Что не работает — одна функция для шапки панели, вкладки и бота (Ч2б2.14).
3. Telegram: куда ушли клиенты упавшего выхода (Ч2б2.09), почему сервер не работает и одно сообщение на причину (Ч6.17), каждое
   событие «не работает» доходит (Ч2б2.17), кнопка «Состояние» (Ч2б2.11), нагрузка в сотни на картинке (Ч2б2.05).
4. «Система»: набранное и не сохранённое не пропадает молча (Ч6.08).

Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import ast
import glob
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import notify, protos, system, tgbot, tgcard, users  # noqa: E402
from app.engine import Engine, tunnels  # noqa: E402
from app.engine.server import PROBLEM_AFTER  # noqa: E402
from app.engine.tunnels import UpRT  # noqa: E402
from app.i18n import Msg  # noqa: E402

import test_v127_awgoff as ta  # noqa: E402
import test_v127_awgoff2 as ta2  # noqa: E402
import test_v127_p4 as p4  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_texts as tt  # noqa: E402
from test_v125_fix import _fn, _node  # noqa: E402

LANGS = ("ru", "en", "zh", "fa")
NAME = ta.NAME


def js(name):
    return p4.read("app", "static", "js", name)


def dead_pid():
    p = subprocess.Popen([sys.executable, "-c", ""])
    p.wait()
    return p.pid


# ======================================================================================== Docker: причина — одна
class DockerErrorTest(unittest.TestCase):
    BODY = ('{"message":"failed to set up container networking: driver failed programming external connectivity on endpoint '
            'awg-router-wg (%s): Bind for 0.0.0.0:6184 failed: port is already allocated"}')

    def call(self, body, status=500):
        c = mock.Mock(getresponse=lambda: NS(status=status, read=lambda *a: body, getheader=lambda *a: None))
        with mock.patch.object(system, "_UnixHTTP", return_value=c):
            with self.assertRaises(system.SysError) as cm:
                system.docker_api("POST", "/containers/awg-router-wg/start")
        return str(cm.exception)

    def test_same_reason_is_the_same_text(self):
        self.assertEqual(self.call((self.BODY % ("3" * 64)).encode()), self.call((self.BODY % ("c" * 64)).encode()))
        one = self.call((self.BODY % ("3" * 64)).encode())
        self.assertTrue(one.endswith("port is already allocated"), one)        # раньше обрезалось до слов о порте
        self.assertNotIn("3" * 64, one)

    def test_status_stays_and_any_body_is_read(self):
        self.assertIn("HTTP 409", self.call(b'{"message":"Conflict. The container name is in use"}', 409))      # по нему решают
        for body in (b"", b"not json", b"[1]", b'{"x":1}', b"\xff\xfe"):
            self.assertIn("HTTP 500", self.call(body))
        self.assertLessEqual(len(self.call(b'{"message":"' + b"x" * 5000 + b'"}')), 500)


# ======================================================================================== процесс сервера сменился
class AliveTest(ta2.ApiBase):
    """Ч2б2.16, Ч2а3.05: контейнер сделан заново или остановлен, а цель — прежняя: её файлы читались через исчезнувший процесс."""

    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.tmp, "srv")
        ta.off_files(self.tmp)
        self.e.public_v4 = None
        self.t = system.ContainerTarget(NAME, dead_pid(), "awg0", "/opt/amnezia/awg/awg0.conf", "x")
        self.e.target = tr.FakeRouter(self.t)
        self.live = os.getpid()
        real = system.ContainerTarget.read_file
        conf = os.path.join(self.root, "awg0.conf")

        def read(s, p):                                       # файлы живого контейнера — в папке теста
            if s.pid != self.live:
                return real(s, p)
            return p4.read(conf) if p.endswith(".conf") else None
        self.docker = {"Running": True, "Pid": self.live, "StartedAt": "t2"}
        self.fail = None

        def get(path, *a, **kw):
            if self.fail:
                raise self.fail
            return {"State": self.docker, "Mounts": [{"Type": "bind", "Source": self.root, "Destination": "/opt/amnezia/awg"}]}
        for p in (mock.patch.object(system.ContainerTarget, "read_file", read), mock.patch.object(system, "docker_get", get),
                  mock.patch.object(system, "awg_hand_stopped", lambda: self.hand)):
            p.start()
            self.addCleanup(p.stop)
        self.hand = None

    def test_new_process_of_the_same_container(self):
        s = self.m._alive(self.t)
        self.assertEqual((s.pid, s.name, s.started), (self.live, NAME, "t2"))
        self.assertEqual(self.t.started, "x")                              # цель прохода не тронута — её меняет он
        self.assertEqual(self.m.load(self.m._target())[0].port, 51820)
        self.assertTrue(self.m.server_view()["exists"])

    def test_living_one_is_not_asked(self):
        self.fail = AssertionError("Docker спрашивать незачем")
        alive = system.ContainerTarget(NAME, self.live, "awg0", "/x", "x")
        self.assertIs(self.m._alive(alive), alive)

    def test_switched_off_reads_its_files(self):
        self.docker = {"Running": False, "Pid": 0}
        self.e.store.mutate(lambda s: s["settings"].update(awg_on=False))
        s = self.m._alive(self.t)
        self.assertIsInstance(s, system.AwgOff)
        self.assertFalse(s.hand)
        self.assertEqual(self.m.load(s)[0].port, 51820)

    def test_stopped_by_hand(self):
        self.docker = {"Running": False, "Pid": 0}
        self.hand = NAME
        s = self.m._alive(self.t)
        self.assertIsInstance(s, system.AwgOff)
        self.assertTrue(s.hand)

    def test_crashed_or_silent_stays_as_is(self):
        self.docker = {"Running": False, "Pid": 0}             # упал сам: решает проход, а не вид «выключен»
        self.assertIs(self.m._alive(self.t), self.t)
        for x in (system.SysError("docker: boom"), OSError(2, "нет сокета"), http.client.BadStatusLine("")):
            self.fail = x
            self.assertIs(self.m._alive(self.t), self.t)

    def test_again_starts_nothing(self):
        calls = []
        with mock.patch.object(system, "docker_api", lambda *a, **k: calls.append(a)):
            self.m._alive(self.t)
            self.docker = {"Running": False, "Pid": 0}
            self.m._alive(self.t)
        self.assertEqual(calls, [])

    def test_other_servers_too(self):
        wg = system.ContainerTarget("awg-router-wg", dead_pid(), "awgw0", "/x/wg.conf", "x")
        with mock.patch.object(users, "server_of", lambda t, p="awg": wg if p == "wg" else self.t):
            self.assertEqual(self.m._proto_server("wg").pid, self.live)

    def test_tab_waits_for_the_pass(self):
        # упал между двумя проходами: ждать проход — и вне замка движка (проходу нужен он же)
        self.docker = {"Running": False, "Pid": 0}
        self.e.lock = mock.MagicMock()
        n = []

        def trigger():
            n.append(1)
            if len(n) == 3:
                self.e.target = tr.FakeRouter(system.ContainerTarget(NAME, self.live, "awg0", "/opt/amnezia/awg/awg0.conf", "y"))
        self.e.trigger = trigger
        self.assertTrue(self.m.server_view()["exists"])
        self.assertEqual(len(n), 3)
        self.assertFalse(self.e.lock.__enter__.called)

    def test_tab_does_not_wait_forever(self):
        self.docker = {"Running": False, "Pid": 0}
        t0 = time.monotonic()
        with mock.patch.object(users.ServerManager, "VIEW_WAIT", 0.3), self.assertRaises(users.UserError) as cm:
            self.m.server_view()
        self.assertEqual(cm.exception.msg.key, "srv.no_server")
        self.assertLess(time.monotonic() - t0, 3)

    def test_failed_server_is_not_running_on_the_tab(self):
        # вход закрыт или интерфейса нет, а контейнер работает: вкладка говорит то же, что шапка
        for servers, want in (({"awg": "down", "wg": "on"}, (True, False)), ({"awg": "on", "wg": "down"}, (False, True)), ({}, (False, False)),
                              (None, (False, False))):
            self.e.servers = servers
            v = self.m.server_view()
            self.assertEqual((v["failed"], v["wg"]["failed"]), want, servers)
            self.assertTrue(v["running"])                          # «Перезапустить» нужна как раз лежащему


# ======================================================================================== что не работает
class ServersNowTest(unittest.TestCase):
    """Ч2б2.14: до 1.27.0 «цель есть, правила стоят» значило «работает»; с тремя серверами шапка и бот оставались зелёными."""

    def eng(self, on=("awg", "wg", "socks"), kind="router", **attrs):
        e = Engine.__new__(Engine)
        st = {"settings": {"awg_on": "awg" in on, "wg": {"on": "wg" in on}, "socks": {"on": "socks" in on}}}
        e.target = NS(kind=kind, exists=True)
        self.srv = {p: NS(key="k-" + p) for p in protos.PROTOS}
        e.store = mock.Mock(snapshot=lambda: st)
        e.lock = mock.MagicMock()
        for k, v in attrs.items():
            setattr(e, k, v)
        return e

    def now(self, e):
        with mock.patch.object(system, "server_of", lambda t, p="awg": self.srv[p]):
            return e.servers_now(e.target, e.store.snapshot())

    def test_all_on_and_all_off(self):
        self.assertEqual(self.now(self.eng()), {"awg": "on", "wg": "on", "socks": "on"})
        self.assertEqual(self.now(self.eng(on=())), {"awg": "off", "wg": "off", "socks": "off"})
        e = self.eng()
        e.target = None
        self.assertEqual(self.now(e), {})
        e.target = NS(kind="router", exists=False)
        self.assertEqual(self.now(e), {})

    def test_each_reason(self):
        for attrs, proto in (({"_awg_fail": "x"}, "awg"), ({"_srv_up": False}, "awg"), ({"_guard_fail": "k-awg"}, "awg"), ({"_wg_fail": "x"}, "wg"),
                             ({"_wg_down": 5.0}, "wg"), ({"_wg_down": 0.0}, "wg"), ({"_guard_fail_wg": "k-wg"}, "wg"), ({"_socks_fail": "x"}, "socks"),
                             ({"_socks_port_fail": (1, "x")}, "socks"), ({"_socks_mute": {"since": 1}}, "socks"), ({"_guard_fail_socks": "k-socks"}, "socks")):
            got = self.now(self.eng(**attrs))
            self.assertEqual([p for p, v in got.items() if v == "down"], [proto], attrs)

    def test_guard_of_the_previous_container_is_not_this_one(self):
        self.assertEqual(self.now(self.eng(_guard_fail="k-old"))["awg"], "on")

    def test_input_is_missing(self):
        e = self.eng()
        self.srv["wg"] = None
        self.assertEqual(self.now(e)["wg"], "down")

    def test_awg_files_only(self):
        for hand, want in ((True, "hand"), (False, "down")):
            e = self.eng()
            off = mock.Mock(spec=system.AwgOff, hand=hand)
            self.srv["awg"] = off
            self.assertEqual(self.now(e)["awg"], want)

    def test_dns_program(self):
        self.assertEqual(self.now(self.eng(dns_state={"state": "error"}))["dns"], "down")
        self.assertNotIn("dns", self.now(self.eng(dns_state={"state": "on"})))

    def test_demo_has_no_inputs(self):
        e = self.eng(kind="demo")
        self.srv["wg"] = self.srv["socks"] = None
        self.assertEqual(self.now(e), {"awg": "on", "wg": "on", "socks": "on"})

    def problem(self, e, servers, t):
        with mock.patch.object(Engine, "servers_now", lambda *a: servers):
            e.note_servers(t)
        return e.server_problem(t)

    def test_only_after_a_while(self):
        e = self.eng()
        bad = {"awg": "on", "wg": "down", "socks": "on"}
        self.assertIsNone(self.problem(e, bad, 100.0))                       # перезапуск — не мигает
        self.assertIsNone(self.problem(e, bad, 100.0 + PROBLEM_AFTER - 1))
        self.assertEqual(self.problem(e, bad, 100.0 + PROBLEM_AFTER), "wg")
        self.assertIsNone(self.problem(e, {**bad, "wg": "on"}, 130.0))
        self.assertIsNone(self.problem(e, bad, 131.0))                       # упал снова — срок заново

    def test_which_one_is_named(self):
        for servers, want in (({"awg": "down", "wg": "down"}, "awg"), ({"awg": "hand", "wg": "on"}, "hand"), ({"awg": "on", "socks": "down"}, "socks"),
                              ({"awg": "on", "dns": "down"}, "dns")):
            e = self.eng()
            self.problem(e, servers, 0.0)
            self.assertEqual(self.problem(e, servers, PROBLEM_AFTER + 1.0), want)

    def test_all_off(self):
        e = self.eng()
        e.servers = {"awg": "off", "wg": "off", "socks": "off"}
        self.assertTrue(e.all_servers_off())
        e.servers = {"awg": "off", "wg": "on", "socks": "off"}
        self.assertFalse(e.all_servers_off())
        e.servers = {}
        self.assertFalse(e.all_servers_off())

    def test_after_every_pass(self):
        src = p4.read("app", "engine", "__init__.py")
        loop = src[src.index("    def _loop("):]
        loop = loop[:loop.index("\n    def ", 10)]
        self.assertLess(loop.index("self.reconcile()"), loop.index("self.note_servers()"))


class StateAndBotTest(unittest.TestCase):
    """Шапка панели (/api/state) и «Состояние» бота — из одного места."""

    def test_state(self):
        from app.api import state
        want = {"hand": "srv.awg_stopped", "awg": "srv.no_awg", "wg": "srv.no_wg", "socks": "srv.no_socks", "dns": "srv.no_dns"}
        self.assertEqual({k: v.key for k, v in state.SERVER_PROBLEMS.items()}, want)
        dicts = tt.dicts(tt.read("app", "static", "i18n.js"))
        for l in LANGS:
            for k in want.values():
                self.assertTrue(dicts[l].get(k), (l, k))
        for problem, off in ((None, False), ("wg", False), (None, True)):
            with mock.patch.object(type(state.engine), "server_problem", lambda s, now=None: problem), \
                    mock.patch.object(type(state.engine), "all_servers_off", lambda s: off), \
                    mock.patch.object(state.engine, "servers", {"awg": "on"}, create=True):
                v = state._state_view()
            self.assertEqual((v["server_problem"] and v["server_problem"].key, v["all_off"], v["servers"]),
                             (problem and want[problem], off, {"awg": "on"}))

    def bot(self, target=True, err=None, problem=None, off=False):
        target = NS(exists=True) if target is True else target
        from app.api import telegram as api
        e = mock.Mock(target=target, target_error=err, clients=[])
        e.server_problem.return_value, e.all_servers_off.return_value = problem, off
        with mock.patch.object(api, "engine", e), mock.patch.object(api, "store", mock.Mock()), \
                mock.patch.object(api, "notifier", mock.Mock()):
            s = api._bot_status()
        return s["server_ok"], s["server_bad"], s["all_off"]

    def test_bot(self):
        self.assertEqual(self.bot(), (True, None, False))
        self.assertEqual(self.bot(target=None), (False, "awg", False))
        self.assertEqual(self.bot(target=NS(exists=False)), (False, "awg", False))
        self.assertEqual(self.bot(err="x"), (False, "awg", False))
        for p, bad in (("wg", "wg"), ("socks", "socks"), ("dns", "dns"), ("awg", "awg"), ("hand", "awg")):
            self.assertEqual(self.bot(problem=p), (False, bad, False))
        self.assertEqual(self.bot(off=True), (False, None, True))

    def test_bot_words(self):
        line = tgbot.Bot._server_line
        for l in LANGS:
            tx = tgbot.TEXTS[l]
            self.assertEqual(line(l, {"server_ok": True}), tx["st_ok"])
            for bad in ("wg", "socks", "dns"):
                self.assertIn(tx["ps_bad_" + bad], line(l, {"server_ok": False, "server_bad": bad}))
            self.assertEqual(line(l, {"server_ok": False, "server_bad": "awg", "all_off": True}), tx["st_bad"])
            self.assertEqual(line(l, {"server_ok": False}), tx["st_bad"])
            self.assertIn(tx["ps_all_off"], line(l, {"server_ok": False, "server_bad": None, "all_off": True}))

    def test_picture(self):
        base = dict(version="1.27.0", latest=None, servers={"awg": {"state": "on", "version": "3.1", "engine": "go"}}, v4="203.0.113.5", v4_state="ok", v6=None, dns=None,
                    uptime=90, memory=None, cores=2, load="0.1 · 0.1 · 0.1", online=3, total=9, month=("44.5", "u_gb"))
        real, seen = tgcard.Painter.run, []

        def run(s, style, pieces, *a, **k):
            if style == "pill":
                seen.append(pieces)
            return real(s, style, pieces, *a, **k)
        with mock.patch.object(tgcard.Painter, "run", run):
            for ok, bad, off, key in ((True, None, False, "ps_ok"), (False, "awg", False, "ps_bad"), (False, None, False, "ps_bad"), (False, "wg", False, "ps_bad_wg"),
                                      (False, "socks", False, "ps_bad_socks"), (False, "dns", True, "ps_bad_dns"), (False, None, True, "ps_all_off")):
                seen.clear()
                tgcard.status(tgbot.TEXTS["ru"], "ru", {**base, "ok": ok, "bad": bad, "all_off": off})
                self.assertIn(tgbot.TEXTS["ru"][key], str(seen), (ok, bad, off))
        self.assertEqual(len({str(x) for x in tgcard.PILL.values()}), 3)      # выключены все — ни зелёная, ни красная
        self.assertEqual(set(tgcard.PILL), {True, False, None})


# ======================================================================================== Telegram
class ErrorEventsTest(unittest.TestCase):
    """Ч2б2.17: каждое событие «не работает» доходит до Telegram или стоит в списке «не шлём» с причиной."""

    # выключили в панели, а сервер не остановился: человек в этот миг смотрит на ответ панели, порт уже закрыт воротами (WireGuard — его
    # подсети нет в правилах, а awgw0 в них закрыт)
    QUIET = {"ev.awg_off_failed", "ev.wg_off_failed"}

    @staticmethod
    def errors():
        out = set()
        for f in glob.glob(os.path.join(ROOT, "app", "engine", "*.py")):
            for n in ast.walk(ast.parse(p4.read(f))):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "event" and n.args \
                        and "error" in [x.value for x in ast.walk(n.args[0]) if isinstance(x, ast.Constant)]:
                    out |= {x.value for x in ast.walk(n.args[1]) if isinstance(x, ast.Constant) and str(x.value).startswith("ev.")} \
                        or {"ev.upstream_error"}                       # _exit_said: ключ — переменной
        return out

    def test_every_error_reaches_telegram(self):
        errors = self.errors()
        self.assertGreaterEqual(len(errors), 19, errors)
        self.assertIn("ev.socks_input_failed", errors)
        self.assertEqual(errors - set(notify.ENGINE_EVENTS), self.QUIET)
        for k in errors - self.QUIET:
            kind, key = notify.ENGINE_EVENTS[k]
            self.assertIn(kind, notify.KINDS, k)
            for l in LANGS:
                self.assertTrue(notify.TEXTS[l].get(key), (l, key))

    def test_status_button(self):
        """Ч2б2.11: под каждым сообщением «сервер не работает» — «Состояние»; смена движка ядра — не про то, работает ли сервер."""
        for k in self.errors() - self.QUIET:
            kind, key = notify.ENGINE_EVENTS[k]
            if kind != "server" or key.startswith("kernel") or key == "sni_failed":
                continue
            for l in LANGS:
                b = tgbot.notify_buttons(key, {}, l)
                self.assertEqual(b, tgbot.kb([(tgbot.tr(l, "b_status"), "st")]), key)
        for key in tgbot.STATUS_KEYS:
            self.assertIn(key, notify.TEXTS["ru"])
        self.assertIsNone(tgbot.notify_buttons("backup", {}, "ru"))
        # у выхода, который не запускается, — кнопка этого выхода, как у «перестал работать»
        self.assertEqual(tgbot.notify_buttons("exit_error", {"uid": "u1"}, "ru"), tgbot.notify_buttons("exit_down", {"uid": "u1"}, "ru"))
        self.assertIsNotNone(tgbot.notify_buttons("exit_error", {"uid": "u1"}, "ru"))


class ReasonTest(unittest.TestCase):
    """Ч6.17: «Сервер не работает» — и почему."""

    def said(self, lang, key, **p):
        return notify.render(lang, key, "h", **p)

    def test_port_is_busy_in_words(self):
        for err in ("Docker API POST /containers/x/start: HTTP 500 … Bind for 0.0.0.0:6184 failed: port is already allocated",
                    "[Errno 98] Address already in use", "listen udp 0.0.0.0:6184: bind: address already in use"):
            for l in LANGS:
                for key in ("wg_input_failed", "socks_input_failed", "server_start_failed"):
                    s = self.said(l, key, error=err)
                    self.assertIn(notify.TEXTS[l]["port_busy"], s)
                    self.assertNotIn("HTTP 500", s)

    def test_other_reason_as_is(self):
        self.assertIn("no space left on device", self.said("ru", "wg_input_failed", error="no space left on device"))
        self.assertIn("(x)", self.said("ru", "wg_input_failed", error="bad {x}"))             # фигурные скобки чужого текста — не наши поля
        self.assertLess(len(self.said("ru", "wg_input_failed", error="y" * 5000)), 600)

    def test_no_reason_no_tail(self):
        for e in (None, "", Msg("sys.wg_subnet_clash")):
            s = self.said("ru", "wg_input_failed", error=e)
            self.assertEqual(s, self.said("ru", "wg_input_failed"))
        self.assertNotIn("boom", self.said("ru", "guard_closed", name="x", error="boom"))

    def test_once_for_one_reason(self):
        # номер контейнера в тексте Docker — новый на каждую попытку: до 360 одинаковых сообщений в час
        e = Engine.__new__(Engine)
        said = []
        e.event = lambda lv, m: said.append(m.key)
        for x in ("3", "c", "e"):
            err = system.SysError(system._docker_error("POST", "/containers/w/start", 500, (DockerErrorTest.BODY % (x * 64)).encode()))
            if getattr(e, "_wg_fail", None) != str(err):
                e._wg_fail = str(err)
                e.event("error", Msg("ev.wg_input_failed", error=str(err)))
        self.assertEqual(said, ["ev.wg_input_failed"])


class ExitDownTest(unittest.TestCase):
    """Ч2б2.09: «на резервном выходе» приходило и тогда, когда резерв — «Блокировать»."""

    def setUp(self):
        self.st = {"settings": {}, "upstreams": [{"id": "a", "name": "NL", "num": 1, "fallback": "block"},
                                                  {"id": "b", "name": "DE", "num": 2, "fallback": "up:a"},
                                                  {"id": "c", "name": "FR", "num": 3, "fallback": "direct"}]}
        for u in self.st["upstreams"]:
            u.update(enabled=True, config="x")
        e = self.e = Engine.__new__(Engine)
        e.store = mock.Mock(snapshot=lambda: self.st)
        e.events = []
        e.event = lambda lv, m: e.events.append((lv, m))
        e.health = {"a": {"healthy": True}, "b": {"healthy": True}, "c": {"healthy": True}}

    def then(self, uid, fb, **health):
        u = next(x for x in self.st["upstreams"] if x["id"] == uid)
        u["fallback"] = fb
        self.e.health[uid] = {"healthy": False, "state": "stale"}
        for k, v in health.items():
            self.e.health[k] = v
        return self.e._exit_then(self.st, u)

    def test_where_clients_go(self):
        m = self.then("b", "up:a")
        self.assertEqual((m.key, m.p), ("ev.then_via", {"to": "NL"}))
        self.assertEqual(self.then("b", "direct").key, "ev.then_direct")
        self.assertEqual(self.then("b", None).key, "ev.then_direct")
        self.assertEqual(self.then("b", "block").key, "ev.then_block")
        # резерв — другой выход, он тоже лежит, а его резерв «Блокировать»: без интернета, но «Блокировать» выбрали не у этого
        self.assertEqual(self.then("b", "up:a", a={"healthy": False, "state": "stale"}).key, "ev.then_none")

    def test_two_fall_back_to_each_other(self):
        self.st["upstreams"][0]["fallback"] = "up:b"
        self.assertEqual(self.then("b", "up:a", a={"healthy": False, "state": "stale"}).key, "ev.then_none")

    def test_telegram_words(self):
        seen = []
        n = notify.Notifier.__new__(notify.Notifier)
        n.event = lambda kind, key, refs=None, **p: seen.append((kind, key, p))
        ends = {"via": {"to": "NL"}, "direct": {}, "block": {}, "none": {}}
        for key, tkey in (("ev.upstream_failed", "exit_down"), ("ev.upstream_no_traffic", "exit_no_traffic"), ("ev.upstream_error", "exit_error")):
            for how, p in ends.items():
                seen.clear()
                n.engine_event(Msg(key, name="DE", uid="b", then=Msg("ev.then_" + how, **p)))
                self.assertEqual(seen[0][:2], ("exit", tkey))
                for l in LANGS:
                    s = notify.render(l, tkey, "h", **seen[0][2])
                    self.assertIn(notify.TEXTS[l]["then_" + how].replace("{to}", "NL"), s)
                    self.assertNotIn("{", s)
                    self.assertIn("DE", s)
        for l in LANGS:                                     # сообщение без продолжения (старое событие) — без дыры
            self.assertNotIn("{", notify.render(l, "exit_down", "h", name="DE"))

    def test_socks_exit_says_after_the_state_is_written(self):
        # два выхода — резерв друг у друга, один уже лежит: до записи ответом был бы сам только что упавший
        u = {**self.st["upstreams"][1], "config": "socks5://198.51.100.9:1080"}
        self.st["upstreams"][1] = u
        self.st["upstreams"][0]["fallback"] = "up:b"
        self.e.health["a"] = {"healthy": False, "state": "stale"}
        r = UpRT(5, "h", "k", "socks5")
        self.e._sox_ports = {("b", None): 10500}
        r.socks_ip, r.started = "198.51.100.9", 0
        r.proc = None
        self.e._socks_res = {"b": {"ok": False, "ms": None, "at": 1000.0, "error": "x", "since": 0}}
        self.e._socks_busy, self.e._parsed, self.e._rr_busy = {"b"}, {}, set()
        with mock.patch.object(tunnels.config, "DRY_RUN", False):
            self.e._socks_health(None, u, r, 1001.0, {"exits": {"b": {}}, "ports": [10500]}, st=self.st)
        (lv, m), = self.e.events
        self.assertEqual((lv, m.key, m.p["then"].key, m.p["uid"]), ("warn", "ev.upstream_failed", "ev.then_none", "b"))

    def failed(self, err="boom", quiet=False, uid="b"):
        self.e._up_fail = getattr(self.e, "_up_fail", {})
        self.e._failed_up(uid, "sig", err, next(x for x in self.st["upstreams"] if x["id"] == uid), quiet=quiet)
        return [(lv, m.key) for lv, m in self.e.events]

    def test_start_failed_is_said(self):
        """Ч2б2.17: «туннель не запускается» в Telegram не уходило вовсе — ни «перестал», ни «снова работает»."""
        self.assertEqual(self.failed(), [("error", "ev.upstream_error")])
        self.assertIs(self.e.health["b"]["healthy"], False)            # «снова работает» придёт, когда встанет
        self.assertEqual(self.e.events[0][1].p["then"].key, "ev.then_via")
        self.assertEqual(self.e.events[0][1].p["error"], "boom")
        self.assertEqual(len(self.failed()), 1)                        # та же причина — один раз
        self.assertEqual(len(self.failed("other")), 2)

    def test_quiet_failure_of_a_worked_exit(self):
        self.assertEqual(self.failed(quiet=True), [("warn", "ev.upstream_failed")])
        self.assertEqual(len(self.failed(quiet=True)), 1)              # уже лежит — не повторять

    def test_texts_in_the_journal(self):
        d = tt.dicts(tt.read("app", "static", "i18n.js"))
        for l in LANGS:
            for k in ("ev.upstream_failed", "ev.upstream_no_traffic", "ev.upstream_error"):
                self.assertTrue(d[l][k].endswith("{then}"), (l, k))
            for k in ("ev.then_via", "ev.then_direct", "ev.then_block", "ev.then_none"):
                self.assertTrue(d[l].get(k), (l, k))
            self.assertIn("{to}", d[l]["ev.then_via"])

    def test_pairs(self):
        """«Не запускается» и «снова работает» — одна пара: иначе после починки повтор глушился бы."""
        p = notify.STATE_PAIRS["exit_error"]
        self.assertEqual(p, notify.STATE_PAIRS["exit_up"])
        self.assertIn("exit_down", p)


class TelegramTextsTest(unittest.TestCase):
    def test_chinese_quotes(self):
        """Ч2б2.08: в китайском у уведомлений — те же 「」, что в панели и боте."""
        for name, tx in (("notify", notify.TEXTS["zh"]), ("tgbot", tgbot.TEXTS["zh"])):
            self.assertEqual([k for k, v in tx.items() if re.search("[“”«»\"]", str(v))], [], name)
        self.assertIn("「{name}」", notify.TEXTS["zh"]["exit_down"])

    def test_address_down_says_whose_fallback(self):
        self.assertIn("на своих резервах", notify.TEXTS["ru"]["addr_down"])

    def test_load_fits(self):
        """Ч2б2.05: нагрузка в сотни — мельче, а не поверх подписи; обычная — прежним размером."""
        base = dict(version="1.27.0", latest=None, servers={"awg": {"state": "on", "version": "3.1", "engine": "go"}}, v4="203.0.113.5", v4_state="ok", v6=None, dns=None,
                    uptime=90, memory=None, cores=2, online=3, total=9, month=("44.5", "u_gb"), ok=True)
        real, seen = tgcard.Painter.row, []

        def row(p, y, icon, label, value, *a, **k):
            if icon == "pulse":
                seen.append((p.width(label) + p.width(value), {x.style for x in value}))
            return real(p, y, icon, label, value, *a, **k)
        with mock.patch.object(tgcard.Painter, "row", row):
            for l in LANGS:
                for nums, usual in (([0.14, 0.11, 0.09], True), ([1024.33, 999.99, 1000.0], False), (None, True)):
                    seen.clear()
                    tgcard.status(tgbot.TEXTS[l], l, {**base, "load": tgbot.fmt_load(nums, l)})
                    (width, styles), = seen
                    self.assertLessEqual(width, tgcard.W - 2 * tgcard.PAD_X - 40 - tgcard.GAP - tgcard.VALUE_GAP, (l, nums))
                    if usual:
                        self.assertEqual(styles, {"sval"}, (l, nums))


# ======================================================================================== вкладка «Сервер» в node
# страница — поддельная (p4.STUBS): часы, таймеры и ответы панели — из теста; элемент #s-form и прочие — простые объекты
ASYNC = r"""
const CALLS = [], Q = { server: [], other: [] };
let clock = 1000000;
const Date = { now: () => clock };
const timers = [];
function setTimeout(fn, ms) { const id = timers.push({ at: clock + (ms || 0), fn, on: true }); return id; }
function clearTimeout(id) { if (timers[id - 1]) timers[id - 1].on = false; }
const flush = async () => { for (let i = 0; i < 30; i++) await null; };
/** часы вперёд: таймеры по очереди, между ними — обещания */
async function pass(ms) {
  await flush();
  const end = clock + ms;
  for (;;) {
    const next = timers.filter((x) => x.on && x.at <= end).sort((a, b) => a.at - b.at)[0];
    if (!next) break;
    next.on = false; clock = Math.max(clock, next.at); next.fn(); await flush();
  }
  clock = end; await flush();
}
async function api(m, path, body) {
  CALLS.push([m, path, body]);
  const q = path === "server" && m === "GET" ? Q.server : Q.other;
  const a = q.length > 1 ? q.shift() : q[0];
  if (a && a.fail) throw Object.assign(new Error(a.fail), a);
  return a === undefined ? {} : JSON.parse(JSON.stringify(a));
}
async function refresh(auto = false, saved = null) { CALLS.push(["refresh", auto]); if (HOOK.refresh) HOOK.refresh(); }
const HOOK = {};
async function ask() { return true; }
function reconnectToast() {}
function goTab(x) { CALLS.push(["goTab", x]); }
function copyText() {}
const gets = () => CALLS.filter((c) => c[0] === "GET" && c[1] === "server").length;
document.createElement = () => ({ set innerHTML(v) { this.h = v; }, get innerHTML() { return this.h; },
  get content() { return { firstElementChild: this.h ? { outerHTML: this.h } : null }; } });
const el = (o = {}) => ({ innerHTML: "", hidden: false, inert: false, dataset: {}, value: "", classList: { add() {}, remove() {} }, ...o });
"""


def page(code, srv=None, state=None, proto="awg"):
    """server.js и addrs.js как есть; code — тело async-функции, что вернёт — то и ответ."""
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("нет node")
    st = {"clients": [], "addrs": {}, "settings": {}, "target": {}, "servers": {"awg": "on", "wg": "on"}, **(state or {})}
    src = "\n".join((p4.STUBS, ASYNC, js("addrs.js"), js("server.js"), f"""
S = {json.dumps(st)};
SRV = {json.dumps(srv or p4.srv_view())};
srvDraft = {{ ...SRV.params }};
srvProto = {json.dumps(proto)};
srvDrawn = srvForm(SRV);
srvSeen = JSON.stringify(S.servers);
(async () => {{ {code} }})().then((x) => process.stdout.write(JSON.stringify(x ?? null)),
  (e) => {{ process.stderr.write(String(e.stack)); process.exitCode = 1; }});
"""))
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
        f.write(src)
    try:
        r = subprocess.run([node, f.name], capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(f.name)
    if r.returncode:
        raise AssertionError(r.stderr[-2500:])
    return json.loads(r.stdout)


def view(**over):
    return p4.srv_view(panel_dns_state={"state": "on", "listen": "10.8.1.1"}, **over)


class TabStateTest(unittest.TestCase):
    def state(self, proto="awg", **over):
        return page("return srvState();", view(protos=["awg", "wg", "socks"], **over), proto=proto)

    def test_words(self):
        self.assertEqual(self.state(), "on")
        self.assertEqual(self.state(awg_on=False), "off")
        self.assertEqual(self.state(running=False), "down")
        self.assertEqual(self.state(failed=True), "down")                        # контейнер работает, а вход закрыт
        self.assertEqual(self.state(hand=True, running=False), "hand")
        self.assertEqual(self.state(hand=True, gone=True, running=False), "down")
        self.assertEqual(self.state("wg", wg={"failed": True}), "down")
        self.assertEqual(self.state("socks", socks={"on": True, "running": True, "listening": False}), "down")
        self.assertEqual(self.state("socks", socks={"on": True, "running": True, "listening": True}), "on")

    def test_starting_after_save(self):
        out = page("""const a = srvStateHtml(); srvWaitTill = clock + 5000; const b = srvStateHtml(); SRV.running = true; const c = srvStateHtml();
                      return [a, b, c];""", view(running=False))
        self.assertIn("srv.st_down", out[0])
        self.assertIn("warn-text", out[0])
        self.assertIn("eng.starting", out[1])                                    # ещё запускается — не «не работает» и не оранжевым
        self.assertNotIn("warn-text", out[1])
        self.assertIn("srv.st_on", out[2])

    def test_settled(self):
        for over, want in (({}, True), ({"running": False}, False), ({"wg": {"running": False}}, False), ({"wg": {"running": False, "on": False}}, True),
                           ({"wg": {"running": False, "available": False}}, True), ({"panel_dns_state": None}, False),
                           ({"panel_dns_state": {"state": "error"}}, False), ({"panel_dns": False, "panel_dns_state": None}, True),
                           ({"awg_on": False, "running": False, "wg": {"on": False}, "panel_dns_state": None}, True), ({"kind": "demo", "running": False}, True)):
            v = {**view(), **{k: x for k, x in over.items() if k != "wg"}}
            v["wg"] = {**v["wg"], **over.get("wg", {})}
            self.assertEqual(page("return srvSettled();", v), want, over)


class AfterSaveTest(unittest.TestCase):
    """Ч2б2.13, Ч2б2.16, Ч2б2.04."""

    DOWN, UP = view(running=False), view()
    NOT_FOUND = {"fail": "не найден", "key": "srv.no_server"}

    def run_save(self, answers, ms=30000, more="", dom=""):
        return page(f"""Q.server = {json.dumps(answers)}; const SEEN = [];
            DOM["#s-kv"] = el(); DOM["#s-form"] = el(); DOM["#s-bar"] = el(); {dom}
            render = () => {{ LOG.render++; DOM["#s-form"] = el({{ inert: srvSaving }}); DOM["#s-kv"] = el({{ innerHTML: srvKv() }}); }};
            srvLock(true); SEEN.push(["lock", DOM["#s-form"].inert]);
            const done = srvReload(); {more}
            for (let i = 0; i < {ms} / 500; i++) {{ await pass(500); SEEN.push([SRV.exists, SRV.error || "", (/st_(on|down|off|hand)|eng.starting/.exec(DOM["#s-kv"].innerHTML) || [""])[0], DOM["#s-form"].inert]); }}
            return [SEEN, gets(), LOG.render, srvWaitTill, CALLS.filter((c) => c[0] === "refresh")];""", view())

    def test_comes_up_by_itself(self):
        seen, gets, renders, till, refreshes = self.run_save([self.DOWN, self.DOWN, self.DOWN, self.UP])
        states = [x[2] for x in seen[1:]]
        self.assertEqual(states[0], "eng.starting")
        self.assertEqual(states[-1], "st_on")
        self.assertNotIn("st_down", states)
        self.assertEqual((gets, renders, till), (4, 1, 0))                       # поднялся — больше не спрашивает; вкладка не рисуется заново
        self.assertEqual(refreshes, [["refresh", True]])                         # шапка и полосы — без перерисовки вкладки

    def test_never_comes_up(self):
        seen, gets, _, till, _ = self.run_save([self.DOWN])
        states = [x[2] for x in seen[1:]]
        self.assertIn("eng.starting", states)
        self.assertEqual(states[-1], "st_down")
        self.assertEqual(till, 0)
        self.assertLessEqual(gets, 22)                                           # раз в секунду, не дольше 20 с
        self.assertGreaterEqual(gets, 18)

    def test_not_found_is_ask_again(self):
        seen, gets, _, _, _ = self.run_save([self.NOT_FOUND, {"fail": "связь", "offline": True}, self.NOT_FOUND, self.UP])
        self.assertEqual({x[1] for x in seen[1:]}, {""})                         # вкладка не подменялась ошибкой
        self.assertEqual(gets, 4)
        self.assertEqual(seen[-1][2], "st_on")

    def test_other_error_is_shown(self):
        seen, gets, _, _, _ = self.run_save([{"fail": "err.http", "key": "err.http"}])
        self.assertEqual(seen[-1][:2], [False, "err.http"])
        self.assertEqual(gets, 1)
        seen, gets, _, _, _ = self.run_save([self.NOT_FOUND], ms=40000)          # не нашёлся и за 20 с — сказать
        self.assertEqual(seen[-1][:2], [False, "не найден"])
        self.assertEqual(gets, 21)

    def test_fields_are_closed_until_the_new_form(self):
        seen, *_ = self.run_save([self.NOT_FOUND, self.UP], ms=3000)
        self.assertEqual(seen[0], ["lock", True])
        self.assertTrue(seen[1][3])
        self.assertFalse(seen[-1][3])
        self.assertIn(' inert', page("srvSaving = true; return viewServer().slice(0, 40);", view()))
        self.assertNotIn(' inert', page("return viewServer().slice(0, 40);", view()))

    def test_lock_in_the_handler(self):
        """Закрыть — с начала запроса; открыть — при вопросе сервера и при ошибке, до рамки у поля."""
        save = js("server.js").split('$("#s-save").onclick', 1)[1]
        self.assertLess(save.index("srvLock(true)"), save.index('await api("PUT", "server", body)'))
        ask = save[save.index("if (r.confirm) {"):]
        self.assertLess(ask.index("srvLock(false)"), ask.index("return;"))
        err = save[save.index("} catch (e) {"):]
        self.assertLess(err.index("srvLock(false)"), err.index("markField("))
        self.assertIn("await srvReload();", save)

    def test_typed_while_it_starts(self):
        # новая форма открыта, сервер ещё поднимается: набранное не трогается, состояние меняется
        out = page(f"""Q.server = {json.dumps([self.DOWN, self.UP])}; SRV = {json.dumps(self.DOWN)}; srvDraft = {{...SRV.params}}; srvDrawn = srvForm(SRV);
            DOM["#s-kv"] = el(); DOM["#s-mtu"] = el({{ value: "1300", dataset: {{ orig: "1376" }} }}); srvWaitTill = clock + 20000; srvTick();
            await pass(5000); return [DOM["#s-mtu"].value, LOG.render, DOM["#s-kv"].innerHTML, SRV.running];""", view())
        self.assertEqual((out[0], out[1], out[3]), ("1300", 0, True))
        self.assertIn("srv.st_on", out[2])

    def test_left_the_tab(self):
        out = page(f"""Q.server = {json.dumps([self.DOWN])}; SRV.running = false; srvWaitTill = clock + 20000; srvTick(); tab = "clients";
            await pass(5000); return gets();""", view())
        self.assertLessEqual(out, 1)

    def test_old_answer_does_not_replace_the_new_form(self):
        out = page("""Q.server = [{ ...SRV, port: 1 }]; const p = srvAsk(); SRV = { ...SRV, port: 2 }; await p; await flush(); return [SRV.port, LOG.render];""", view())
        self.assertEqual(out, [2, 0])
        out = page("""Q.server = [{ ...SRV, port: 1 }]; const p = srvAsk(); srvSaving = true; await p; await flush(); return [SRV.port, LOG.render];""", view())
        self.assertEqual(out, [47823, 0])

    def test_change_of_a_removed_field(self):
        """Поле убирают со страницы вместе с вкладкой — браузер шлёт его «change», а SRV уже нет."""
        show = js("server.js").split("const showBar = () => {", 1)[1]
        self.assertLess(show.index("if (!SRV || !SRV.exists) return;"), show.index("srvBarWarn()"))


class FollowTest(unittest.TestCase):
    """Застывшая вкладка: контейнер остановили командой Docker, сервер упал, поменяли с другого устройства."""

    def follow(self, servers, answer, dom="", code="srvFollow(); await flush();", **over):
        return page(f"""Q.server = [{json.dumps(answer)}]; DOM["#s-kv"] = el(); {dom} S.servers = {json.dumps(servers)}; {code}
            return [gets(), LOG.render, DOM["#s-kv"].innerHTML, srvStale];""", view(**over))

    def test_changed(self):
        hand = view(running=False, hand=True)
        n, renders, html, _ = self.follow({"awg": "hand", "wg": "on"}, hand)
        self.assertEqual((n, renders), (1, 0))
        self.assertIn("srv.st_hand", html)

    def test_nothing_changed(self):
        self.assertEqual(self.follow({"awg": "on", "wg": "on"}, view())[0], 0)
        # одно изменение — один вопрос
        self.assertEqual(self.follow({"awg": "on", "wg": "down"}, view(wg={"failed": True}), code="for (let i = 0; i < 4; i++) { srvFollow(); await flush(); }")[0], 1)

    def test_differs_from_the_header(self):
        # вкладку открыли, пока сервер перезапускался: состояние серверов не менялось, а вкладка говорит «не работает»
        code = 'srvSeen = JSON.stringify(S.servers); srvFollow(); await flush(); srvFollow(); await flush();'
        n, _, html, _ = self.follow({"awg": "on", "wg": "on"}, view(), code="SRV.running = false; " + code)
        self.assertEqual(n, 1)
        self.assertIn("srv.st_on", html)
        n, *_ = self.follow({"awg": "on", "wg": "on"}, view(running=False), code="SRV.running = false; " + code + " clock += 16000; srvFollow(); await flush();")
        self.assertEqual(n, 2)                                                   # не сходится и дальше — не чаще раза в 15 с

    def test_not_while_saving(self):
        self.assertEqual(self.follow({"awg": "down"}, view(), code="srvSaving = true; srvFollow(); await flush();")[0], 0)

    def test_fields_changed_elsewhere(self):
        new = view(client_mtu=1222)
        sv = {"awg": "on", "wg": "off"}
        self.assertEqual(self.follow(sv, new)[1], 1)                              # ничего не набирают — вкладка заново
        typed = 'DOM["#s-mtu"] = el({ value: "1300", dataset: { orig: "1376" } });'
        _, renders, _, stale = self.follow(sv, new, dom=typed)
        self.assertEqual((renders, stale), (0, True))                             # набирают — не трогать, «Отменить» перечитает
        busy = 'const inp = { tagName: "INPUT" }; document.activeElement = inp; DOM["#main"] = { contains: (x) => x === inp };'
        self.assertEqual(self.follow(sv, new, dom=busy)[1], 0)                    # курсор в поле — тоже

    def test_state_is_not_a_field(self):
        out = page("""const a = srvForm(SRV); Object.assign(SRV, { running: false, panel_dns_state: null, failed: true }); SRV.wg.running = false; const b = srvForm(SRV);
                      SRV.wg.port = 5; return [a === b, b === srvForm(SRV)];""", view())
        self.assertEqual(out, [True, False])

    def test_poll_asks(self):
        ref = _fn(js("core.js"), "async function refresh(auto = false, saved = null)")
        self.assertIn('if (tab === "server" && !anyModal()) srvFollow();', ref)     # и когда состояние то же
        self.assertIn("drawBanners(); drawEngine(); drawAddrStatus(); srvFollow();", ref)
        self.assertIn("if (srvStale) SRV = null;", js("server.js").split('$("#s-reset").onclick', 1)[1][:80])


class EngineBlockTest(unittest.TestCase):
    """Ч2б2.02: пока ставится модуль ядра, вкладка рисовалась заново раз в 2 с и стирала набранное."""

    ENG = {"awg_engine": {"server": "go", "fit": True, "choice": "auto", "module": {"loaded": False}, "min": "3", "exits_now": "go"}}

    def test_install_does_not_redraw_the_tab(self):
        out = page("""const b = el(); let drawn = 0; b.replaceWith = () => { drawn++; }; b.outerHTML = "old"; DOM["#engine"] = b;
            Q.other = [{ state: "running", log: [] }, { state: "running", log: [] }, { state: "done", log: ["ok"] }]; engWatching = false; engWatch();
            await pass(100); const first = drawn; await pass(9000); return [LOG.render, first, CALLS.filter((c) => c[0] === "refresh")];""", view(), state=self.ENG)
        self.assertEqual(out[0], 0)
        self.assertEqual(out[1], 1)                                              # а блок «Движок» — сразу, пока модуль ещё ставится
        self.assertEqual(out[2], [["refresh", True]])

    def test_buttons_ask_to_save_first(self):
        typed = 'DOM["#s-mtu"] = el({ value: "1300", dataset: { orig: "1376" } });'
        for call in ('engAction("install", null)', 'engAction("restart", null)', 'engAction("hide", null)', 'engChoose("kernel", null)'):
            out = page(f"{typed} await {call}; return [LOG.toast, CALLS.length];", view(), state=self.ENG)
            self.assertEqual(out, [["srv.save_first"], 0], call)

    def test_choosing_keeps_the_tab(self):
        out = page('await engChoose("kernel", null); return [LOG.render, CALLS];', view(), state=self.ENG)
        self.assertEqual(out[0], 0)
        self.assertEqual([c[:2] for c in out[1]], [["POST", "engine/choose"], ["refresh", True]])

    def test_generate_keeps_fields(self):
        """«Сгенерировать новые» перерисовывает вкладку: набранное в полях — «Сначала сохраните»."""
        gen = js("server.js").split('if (gen) gen.onclick', 1)[1]
        self.assertLess(gen.index("if (srvKeepTyped(false)) return;"), gen.index("await ask("))
        out = page("""DOM["#sh-up"] = el({ value: "5", dataset: { orig: "" } }); return [srvKeepTyped(false), srvDirty(), LOG.toast];""", view())
        self.assertEqual(out, [True, True, ["srv.save_first"]])                   # и скорость (Ч2б2.01)


class WarnLinesTest(unittest.TestCase):
    def test_incoming_address(self):
        """Ч2б2.17: у «Входящего адреса» строка «новые конфиги» — её не ловил ни один тест."""
        code = """for (const k of ["#s-pdns", "#s-dns", "#s-extra"]) DOM[k] = el({ checked: true });
            DOM["#s-in"] = el({ value: %s, dataset: { orig: "203.0.113.5" } }); DOM["#w-in"] = el({ hidden: true }); srvFieldWarns(); return DOM["#w-in"].hidden;"""
        self.assertFalse(page(code % '"vpn.example.com"', view()))
        self.assertTrue(page(code % '"203.0.113.5"', view()))

    def test_words(self):
        """Сам текст оранжевой строки называет, что делать: «новые конфиги», «новая ссылка»."""
        d = tt.dicts(tt.read("app", "static", "i18n.js"))
        for key, words in (("srv.need_configs", ("новые конфиги", "new configs", "新配置", "پیکربندی تازه")),
                           ("srv.need_links", ("ссылк", "link", "链接", "لینک"))):
            for l, w in zip(LANGS, words):
                self.assertIn(w, d[l][key], (key, l))


# ======================================================================================== шапка, «Система», слова
class HeaderTest(unittest.TestCase):
    def header(self, **s):
        core = js("core.js")
        code = f"""
          const t = (k) => k, tm = (x) => x && x.$t ? x.$t : String(x ?? ""), OFFLINE_AFTER = 3;
          let pollFails = {s.pop("fails", 0)}, updatingTo = ""; const updState = () => ({{ state: "idle" }});
          const S = {json.dumps({"target": {"exists": True}, "phase": "ok", "engine": {}, **s})};
          {_fn(core, "function headerState()")}
          {_fn(core, "function statusProblem()")}
          process.stdout.write(JSON.stringify(headerState()));"""
        return json.loads(_node(code))

    def test_green_only_when_all_work(self):
        self.assertEqual(self.header(), ["ok", "status.ok"])
        self.assertEqual(self.header(server_problem=None, all_off=False), ["ok", "status.ok"])
        self.assertEqual(self.header(server_problem={"$t": "srv.no_wg"})[:2], ["bad", "srv.no_wg"])
        self.assertEqual(self.header(all_off=True), ["off", "srv.all_off"])

    def test_older_reasons_first(self):
        p = {"$t": "srv.no_wg"}
        self.assertEqual(self.header(server_problem=p, target=None)[:2], ["bad", "status.err"])
        self.assertEqual(self.header(server_problem=p, target={"exists": False})[2], "srv.missing")
        self.assertEqual(self.header(server_problem=p, target_error={"$t": "x"})[2], "x")
        self.assertEqual(self.header(server_problem=p, phase="server_down")[2], "status.server_down")
        self.assertEqual(self.header(server_problem=p, engine={"last_error": "y"})[2], "banner.apply_error y")
        self.assertEqual(self.header(server_problem=p, sni={"strict": True})[2], "rt.strict_now")
        self.assertEqual(self.header(server_problem=p, phase="starting"), ["busy", "status.starting"])
        self.assertEqual(self.header(server_problem=p, phase="server_restart"), ["busy", "status.server_restart"])
        self.assertEqual(self.header(server_problem=p, fails=5), ["bad", "status.offline"])

    def test_click(self):
        self.assertIn('statusProblem() ? window.scrollTo({ top: 0, behavior: "smooth" }) : goTab("server")', js("core.js"))

    def test_no_dot_at_the_end(self):
        core = _fn(js("core.js"), "function headerState()")
        self.assertIn('t("srv.all_off").replace(/[.。]$/, "")', core)


class KeepTypedTest(unittest.TestCase):
    """Ч6.08: «Система» — вписали токен бота, нажали «Отправить тест», ушли: ничего не сохранено, и панель молчала."""

    def leave(self, tab, typed=0, srv=False, routing=False):
        code = f"""
          const tab = {json.dumps(tab)}, LOG = []; const bars = {{ "#sy-bar": {{ id: "sy", hidden: true }}, "#s-bar": {{ id: "s", hidden: true }}, "#savebar": {{ id: "rt" }} }};
          const $ = (x) => bars[x], routingDirty = () => {json.dumps(routing)}, srvDirty = () => {json.dumps(srv)}, typedFields = () => Array({typed});
          const barLeave = (b) => LOG.push(b.id);
          {_fn(js("clients.js"), "function leaveOk()")}
          process.stdout.write(JSON.stringify([leaveOk(), LOG, bars["#sy-bar"].hidden]));"""
        return json.loads(_node(code))

    def test_leaving(self):
        self.assertEqual(self.leave("system"), [True, [], True])
        self.assertEqual(self.leave("system", typed=1), [False, ["sy"], False])
        self.assertEqual(self.leave("server", srv=True)[:2], [False, ["s"]])
        self.assertEqual(self.leave("routing", routing=True)[:2], [False, ["rt"]])
        self.assertEqual(self.leave("clients", typed=1)[:2], [True, []])          # поиск клиентов — не «несохранённое»

    def unload(self, tab, typed=0, srv=False, routing=False):
        head = js("start.js")
        head = head[head.index("window.addEventListener"):head.index("applyStaticTexts")]
        code = f"""
          const tab = {json.dumps(tab)}; let fn; const window = {{ addEventListener: (n, f) => {{ if (n === "beforeunload") fn = f; }} }};
          const routingDirty = () => {json.dumps(routing)}, srvDirty = () => {json.dumps(srv)}, typedFields = () => Array({typed});
          {head}
          const e = {{ asked: false, preventDefault() {{ this.asked = true; }} }}; fn(e); process.stdout.write(JSON.stringify(e.asked));"""
        return json.loads(_node(code))

    def test_closing_the_page(self):
        self.assertTrue(self.unload("system", typed=1))
        self.assertTrue(self.unload("server", srv=True))
        self.assertTrue(self.unload("routing", routing=True))
        for tab in ("system", "server", "clients"):
            self.assertFalse(self.unload(tab))
        self.assertFalse(self.unload("clients", typed=2))

    def test_typed_comes_back(self):
        core = js("core.js")
        code = f"""
          let tab = "system"; const DOM = {{ a: {{ id: "a", type: "text", value: "x", defaultValue: "" }}, b: {{ id: "b", type: "checkbox", checked: true, defaultChecked: false }},
            c: {{ id: "c", type: "text", value: "same", defaultValue: "same" }}, d: {{ id: "d", type: "text", value: "saved", defaultValue: "" }} }};
          const $ = (s) => DOM[s.slice(1)], $$ = () => Object.values(DOM), kept = {{}}; let back = 0;
          kept.system = () => back++;
          const render = () => {{ for (const e of Object.values(DOM)) {{ if (e.type === "checkbox") e.checked = e.defaultChecked; else e.value = e.defaultValue; }} }};
          {_fn(core, "function typedFields(skip)")}
          {_fn(core, "function renderKeep(skip = null)")}
          const out = []; renderKeep({{ contains: (e) => e.id === "d" }}); out.push(Object.values(DOM).map((e) => e.type === "checkbox" ? e.checked : e.value), back);
          render(); renderKeep(); out.push(back); process.stdout.write(JSON.stringify(out));"""
        self.assertEqual(json.loads(_node(code)), [["x", True, "same", ""], 1, 1])      # сохранённый блок — новым, хук — только когда вернули

    def test_every_redraw_keeps(self):
        core, system_js = js("core.js"), js("system.js")
        self.assertIn("if (auto) render(); else renderKeep(saved);", core)
        self.assertIn("applyStaticTexts(); if (S) { renderStatus(); renderKeep(); }", core)           # смена языка
        # «Система» рисуется заново целиком только кнопкой «Отменить»
        self.assertEqual(re.findall(r".*(?<!Keep)\brender\(\).*", system_js), ['  $("#sy-reset").onclick = () => render();'])
        self.assertNotRegex(js("settings.js"), r"(?<!Keep)\brender\(\)")
        self.assertIn("refreshKeep(btn);", js("addrs.js"))                                             # адрес панели сохранён — набранное в нём прочь

    def test_on_stop_is_typed_too(self):
        s = js("system.js")
        self.assertRegex(s, r'<input type="text" id="s-stop-v" value="\$\{esc\(S\.settings\.on_stop \|\| "keep"\)\}" hidden>')
        self.assertIn('{ on_stop: $("#s-stop-v").value', s)
        kept = s.split("kept.system = () => {", 1)[1].split("\n};", 1)[0]
        for x in ("stopSeg()", '"#tg-via"', '"#sy-host"', '"#sy-own"'):
            self.assertIn(x, kept)

    def test_server_tab_redraws_its_lines(self):
        out = page("""let n = 0; srvShowBar = () => { n++; }; let hint = 0; DOM["#s-in"] = { onchange: () => hint++ }; kept.server(); return [n, hint];""", view())
        self.assertEqual(out, [1, 1])


class WordsTest(unittest.TestCase):
    """Тексты, согласованные владельцем 2026-12-16 (ответы Г и по находкам)."""

    RU = {"rt.subtitle": "Сначала правила по доменам, потом по адресам, сверху вниз.", "cr.subtitle": "Заменяют общие.",
          "sh.down": "Загрузка — всех вместе, Мбит/с", "sh.up": "Отдача — всех вместе, Мбит/с",
          "ex.rate_down": "Загрузка через выход, всего, Мбит/с", "rs.down": "Загрузка по правилу, всего, Мбит/с",
          "tg.backup_hint": "Без пароля файл с ключами открыт всем в чате. Забытый пароль не вернуть.",
          "cl.delete_confirm": "Удалить клиента «{name}» навсегда? Его конфиг перестанет работать.",
          "cl.links_renew_confirm": "Создать новые ссылку и приглашение? Прежние перестанут работать, клиент отключится от бота.",
          "cl.expires_hint": "До конца этого дня. Пусто — бессрочно.", "tg.ev_server": "Сервер недоступен или перезапустился"}

    def test_texts(self):
        d = tt.dicts(tt.read("app", "static", "i18n.js"))
        for k, v in self.RU.items():
            self.assertEqual(d["ru"][k], v)
            for l in LANGS:
                self.assertTrue(d[l].get(k), (l, k))
        for l in LANGS:
            self.assertNotIn("udp", d[l]["srv.v6_not_listening"].lower(), l)       # у SOCKS5 порт и TCP
            self.assertIn("{port}", d[l]["srv.v6_not_listening"])
        self.assertIn('t("cr.subtitle")', js("clientrules.js"))


if __name__ == "__main__":
    unittest.main()
