"""Исправления проверки Я, чат 4б — выход упал и вернулся, сертификат: Я4а.04, Я4а.05, Я4б.01, Я4б.02, Я11б.15. Остальное — рядом со своим:
Я4а.07, 08 — test_v127_s31i, Я4а.10, 22 — test_v126_l2, Я13а.07, 13 — test_v127_s51, девятнадцать мест Я13б.15 — в тестах, которые их
обещали. Каждый тест красный без своего исправления."""
import json
import os
import shutil
import socket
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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sox_net  # noqa: E402
import test_v124_cfdns as tc  # noqa: E402
from app import config, netns, nftgen, panel, probe, socks, srcnet, tlsmgr  # noqa: E402
from app.api import routing  # noqa: E402
from app.api import state as api_state  # noqa: E402
from app.engine import Engine, tunnels  # noqa: E402
from app.engine.common import UpRT  # noqa: E402
from node_page import page  # noqa: E402

LO = "127.0.0.1"
REAL = os.geteuid() == 0 and shutil.which("unshare")


# ==================================================================================== проверка выхода — потоком, а не программой
def serve(talk, port=0):
    """Сервер на 127.0.0.1 сети, где его позвали: talk(соединение) — в своём потоке. → сокет."""
    srv = socket.create_server((LO, port), backlog=200)

    def one(c):
        with c:
            try:
                talk(c)
            except OSError:
                pass

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv


def site(c):
    """«Сайт»: на начало TLS отвечает байтом."""
    if c.recv(4096):
        c.sendall(b"\x15")


def proxy(c):
    c.recv(300)
    c.sendall(b"\x05\x00")
    c.recv(300)
    c.sendall(b"\x05\x00\x00\x01" + bytes(6))
    site(c)


def silent(c):
    """Прокси, который принял соединение и молчит."""
    c.recv(300)
    c.recv(300)


@unittest.skipUnless(REAL, "своя сеть — только root")
class InsideTest(unittest.TestCase):
    """Чужая сеть настоящая (unshare -n): сайт и прокси слышны только в ней."""

    def setUp(self):
        self.ns = sox_net.Space()
        self.addCleanup(self.ns.close)
        self.ns.run(sox_net.link_up, "lo")
        self.t = mock.Mock(pid=self.ns.p.pid)

    def serve(self, talk, port=0):
        s = self.ns.run(serve, talk, port)
        self.addCleanup(s.close)
        return s.getsockname()[1]

    def test_in_that_network_and_only_there(self):
        port = self.serve(site, 443)
        with self.assertRaises(OSError):
            socket.create_connection((LO, port), 1)
        got = netns.inside(self.t.pid, lambda: [os.readlink("/proc/thread-self/ns/net"), probe.answer_ms(LO)], 5)
        self.assertEqual(got[0], os.readlink(f"/proc/{self.t.pid}/ns/net"))
        self.assertNotEqual(got[0], os.readlink("/proc/thread-self/ns/net"))                 # сам поток панели — где был
        with mock.patch.object(probe, "BEYOND", (LO, "192.0.2.1")):                             # потоки, заведённые внутри, — там же
            self.assertEqual(netns.inside(self.t.pid, lambda: probe.beyond(2, mark=0x2001), 5)["host"], LO)
            self.assertEqual(probe.beyond(1, mark=0x2001), {"ok": False})

    def test_the_mark_is_on_the_socket(self):
        port = self.serve(site)
        for mark in (None, 0x2001):
            s, _ = netns.inside(self.t.pid, lambda mark=mark: probe.sock(LO, port, 2, mark=mark), 5)
            self.addCleanup(s.close)
            self.assertEqual(s.getsockopt(socket.SOL_SOCKET, probe.SO_MARK), mark or 0)
        s, _ = netns.inside(self.t.pid, lambda: probe.sock(LO, port, 2, socket.SOCK_DGRAM, 0x2002), 5)
        self.addCleanup(s.close)
        self.assertEqual(s.getsockopt(socket.SOL_SOCKET, probe.SO_MARK), 0x2002)

    def test_errors_and_time(self):
        def boom():
            raise ValueError("bytes must be in range(0, 256)")
        with self.assertRaisesRegex(ValueError, "range"):
            netns.inside(self.t.pid, boom, 5)
        with self.assertRaises(FileNotFoundError):                                              # процесса нет — контейнер перезапустили
            netns.inside(2 ** 22 + 1, lambda: 1, 5)
        t0, go = time.monotonic(), threading.Event()
        with self.assertRaisesRegex(TimeoutError, "0.2 s"):
            netns.inside(self.t.pid, go.wait, 0.2)
        self.assertLess(time.monotonic() - t0, 2)
        go.set()

    def test_dead_proxies_do_not_hold_the_live_ones(self):
        """Двадцать прокси молчат, пять работают, проверка у всех разом (запуск панели): живые отвечают сразу. С общей очередью на восемь
        мест они ждали бы мёртвых десятки секунд — и их клиенты встали бы на резерв, с «Напрямую» — мимо прокси."""
        live, dead = self.serve(proxy), self.serve(silent)
        out, t0 = {}, time.monotonic()

        def one(i, port):
            r = socks.check_in(self.t, {"host": "proxy.example", "port": port}, LO)
            out[i] = r["ok"], time.monotonic() - t0
        ths = [threading.Thread(target=one, args=(i, dead if i < 20 else live), daemon=True) for i in range(25)]
        for th in ths:
            th.start()
        for th in ths[20:]:
            th.join(8)
        got = [out.get(i) for i in range(20, 25)]
        self.assertTrue(all(x and x[0] for x in got), got)
        self.assertLess(max(x[1] for x in got), 4)
        self.assertFalse([i for i in out if i < 20])                                            # а молчащие ещё молчат

    def test_engine_checks_without_programs(self):
        """Вся дорога движка: выход проверяется за туннелем и на UDP, ни одной программы не запущено."""
        self.serve(site, 443)
        e = Engine.__new__(Engine)
        e.trigger = mock.Mock()
        e.store = mock.Mock(snapshot=lambda: {"upstreams": [{"id": "u1"}]})
        r, d = ruled(4), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.t.ns.side_effect = AssertionError("программа")
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(probe, "BEYOND", (LO,)), mock.patch.object(probe, "TARGETS", (LO,)), \
                mock.patch.object(tunnels, "BEYOND_SEEN", os.path.join(d, "b.json")), \
                mock.patch.object(tunnels.subprocess, "Popen", side_effect=AssertionError("программа")):
            where, asked = [], probe.udp_only
            probe_ns = mock.patch.object(probe, "udp_only", lambda **kw: (where.append(os.readlink("/proc/thread-self/ns/net")), asked(**kw))[1])
            probe_ns.start()
            self.addCleanup(probe_ns.stop)
            self.assertEqual(e._beyond(self.t, "u1", r, time.time(), "H"), 0)
            self.assertIsNone(e._socks_udp(self.t, "u1", r, time.time()))
            self.wait(lambda: (e.__dict__.get("_beyond_res") or {}).get("u1") and not e._beyond_busy)
            self.assertEqual(e._beyond_res["u1"]["fails"], 0)
            self.wait(lambda: os.path.exists(tunnels.BEYOND_SEEN))
            with open(tunnels.BEYOND_SEEN) as f:
                self.assertEqual(json.load(f), {"u1": "H"})
            self.wait(lambda: (e.__dict__.get("_udp_res") or {}).get("u1"), 25)
            self.assertEqual((e._udp_res["u1"]["udp"], where), (False, [os.readlink(f"/proc/{self.t.pid}/ns/net")]))

    def wait(self, what, secs=8):
        end = time.monotonic() + secs
        while not what() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(what())


class MarkTest(unittest.TestCase):
    """Каждое соединение проверки — с меткой выхода: без неё она идёт мимо выхода, и мёртвый выход «работает»."""

    def test_every_connection_of_the_checks(self):
        for what, check, n in (("за туннелем", lambda: probe.beyond(0.2, mark=0x2001), len(probe.BEYOND)),
                               ("UDP", lambda: probe.udp_only(0.2, mark=0x2001), len(probe.TARGETS))):
            marks = []

            def sock(host, port, timeout=6, kind=socket.SOCK_STREAM, mark=None, marks=marks):
                marks.append((port, mark))
                raise OSError("закрыто")
            with mock.patch.object(probe, "sock", sock):
                got = check()
            self.assertEqual(got, {"ok": False} if what != "UDP" else {"udp": False}, what)
            self.assertGreaterEqual(len(marks), n, what)
            self.assertEqual({m for _, m in marks}, {0x2001}, (what, marks))
            self.assertEqual({p for p, _ in marks}, {443} if what != "UDP" else {53, 443}, what)


def ruled(num=1):
    """Выход, правила которого уже стоят."""
    r = UpRT(num, "h", "k")
    r.ruled = True
    return r


class SeenTest(unittest.TestCase):
    """Я4а.05: проверки нескольких выходов кончились в один миг — память о них цела, и ни одна не застряла."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.e = Engine.__new__(Engine)
        self.e.trigger = mock.Mock()
        self.ids = [f"u{i}" for i in range(24)]
        self.e.store = mock.Mock(snapshot=lambda: {"upstreams": [{"id": x} for x in self.ids]})
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels, "BEYOND_SEEN", os.path.join(self.d, "b.json")),
                  mock.patch.object(tunnels.netns, "inside", lambda pid, fn, timeout: {"ok": True})):
            p.start()
            self.addCleanup(p.stop)

    def test_all_at_once(self):
        """Запись растянута, как на занятом диске: прежде словарь менялся посреди неё, поток падал, и его выход больше не проверялся."""
        def slow(data, f):
            f.write("{")
            for i, (k, v) in enumerate(data.items()):
                f.write(("," if i else "") + f'"{k}":"{v}"')
                time.sleep(0.0005)
            f.write("}")
        fell = []
        with mock.patch.object(tunnels.json, "dump", slow), mock.patch.object(threading, "excepthook", lambda a: fell.append(str(a.exc_value))):
            for x in self.ids:
                self.e._beyond(mock.Mock(pid=1), x, ruled(), time.time(), "H")
            end = time.monotonic() + 20
            while (self.e._beyond_busy or len(self.e._beyond_seen()) < 24 or any(t.name.startswith("beyond-") for t in threading.enumerate())) \
                    and time.monotonic() < end:
                time.sleep(0.01)
        self.assertEqual((fell, self.e._beyond_busy), ([], set()))
        with open(tunnels.BEYOND_SEEN) as f:
            self.assertEqual(json.load(f), dict.fromkeys(self.ids, "H"))

    def test_memory_failed_the_check_goes_on(self):
        """Сорвалось запоминание — итог проверки уже записан, и следующая будет."""
        class Now(threading.Thread):
            def start(self):
                try:
                    self._target()
                except RuntimeError:
                    pass
        r = ruled()
        with mock.patch.object(Engine, "_seen_put", side_effect=RuntimeError("dictionary changed size during iteration")), \
                mock.patch.object(tunnels.threading, "Thread", Now):
            self.e._beyond(mock.Mock(pid=1), "u1", r, 1000.0, "H")
        self.assertEqual((self.e._beyond_busy, self.e._beyond_res["u1"]["fails"]), (set(), 0))

    def test_not_before_the_rules(self):
        """Туннель поднят, а его правил ещё нет (тот же проход): соединение ушло бы без подмены адреса и не ожило бы никогда — ждём."""
        r, asked = UpRT(1, "h", "k"), []
        with mock.patch.object(tunnels.threading, "Thread", lambda target, **kw: mock.Mock(start=lambda: (asked.append(1), target()))):
            self.assertEqual((self.e._beyond(mock.Mock(pid=1), "u1", r, 1000.0, "H"), asked), (0, []))
            r.ruled = True
            self.e._beyond(mock.Mock(pid=1), "u1", r, 1000.1, "H")                                    # следующий же проход, а не через минуту
        self.assertEqual((asked, self.e._beyond_res["u1"]["fails"]), ([1], 0))


# ==================================================================================== сертификат: учётная запись lego испорчена
class AccountTest(tc.LegoTest):
    """Я4б.01: первую попытку оборвали между «ключ записан» и «запись заведена» — lego без конца отвечает accountDoesNotExist."""
    LOST = "ERROR Error error=\"obtain certificate: resolve account by key: acme: error: 400 :: urn:ietf:params:acme:error:accountDoesNotExist :: No account exists with the provided key\"\n" + "tail\n" * 5

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.mine = os.path.join(self.d, "accounts", "acme-v02.api.letsencrypt.org")
        self.other = os.path.join(self.d, "accounts", LO + "_14000")
        for x in (self.mine, self.other, os.path.join(self.d, "certificates")):
            os.makedirs(os.path.join(x, "noemail@example.com"))
        self.runs, self.answers = [], []

        def fake(cmd, **kw):
            self.assertEqual(cmd[:2], ["lego", "run"])
            self.runs.append((cmd, os.path.isdir(self.mine), kw.get("env")))
            rc, err, out = self.answers.pop(0)
            return subprocess.CompletedProcess(cmd, rc, out, err)
        for p in (mock.patch.object(tlsmgr.subprocess, "run", side_effect=fake), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(tlsmgr, "ACME_DIR", self.d), mock.patch.object(tlsmgr.webfront, "listeners", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(tc.reset)
        self.m = self.mgr(alt=())

    def go(self, *answers):
        self.runs.clear()
        self.answers[:] = [(*a, "", "")[:3] for a in answers]
        return self.m._lego()

    def test_forgotten_and_tried_again_once(self):
        with mock.patch.object(self.m, "_load", return_value=True):
            self.assertTrue(self.go((1, self.LOST), (0,)))
        self.assertEqual([x[1] for x in self.runs], [True, False])                  # ко второму разу записи уже нет
        self.assertEqual(self.runs[0][0], self.runs[1][0])
        self.assertIsNone(self.m.error)
        self.assertTrue(os.path.isdir(self.other))                                  # другой сервер ACME и сертификаты — на месте
        self.assertTrue(os.path.isdir(os.path.join(self.d, "certificates")))

    def test_second_error_is_shown_and_no_third_time(self):
        self.assertFalse(self.go((1, self.LOST), (1, "acme: error: 400 :: Timeout during connect")))
        self.assertIn("Timeout during connect", self.m.error)
        os.makedirs(self.mine)
        self.assertFalse(self.go((1, self.LOST), (1, self.LOST)))
        self.assertEqual((len(self.runs), self.answers), (2, []))

    def test_torn_files_are_the_same(self):
        """Питание пропало, пока lego писал свою запись: её файл пуст — тоже навсегда. Ответ — и в stdout."""
        for text in ('could not read the account file "/data/acme/accounts/…/account.json": unexpected end of JSON input',
                     'error loading the private key file "…": invalid key PEM'):
            for a in ((1, text), (1, "", text)):
                os.makedirs(self.mine, exist_ok=True)
                self.assertFalse(self.go(a, (1, "x")))
                self.assertEqual((len(self.runs), os.path.isdir(self.mine)), (2, False), text)

    def test_other_errors_do_not_touch_it(self):
        for text in ("acme: error: 429 :: rateLimited", "get directory at …: dial tcp: i/o timeout", ""):
            self.assertFalse(self.go((1, text)))
            self.assertEqual((len(self.runs), os.path.isdir(self.mine)), (1, True), text)
        with mock.patch.object(self.m, "_load", return_value=True):                 # выдал, а слова — из его рассказа о прошлом
            self.assertTrue(self.go((0, self.LOST)))
        self.assertEqual((len(self.runs), os.path.isdir(self.mine)), (1, True))

    def test_nothing_to_forget(self):
        """Папки нет, сервер назван не адресом или убрать не вышло — повтор ничего не даст."""
        shutil.rmtree(self.mine)
        self.assertFalse(self.go((1, self.LOST)))
        os.makedirs(self.mine)
        with mock.patch.object(config, "ACME_SERVER", "letsencrypt"):
            self.assertFalse(self.go((1, self.LOST)))
        with mock.patch.object(tlsmgr.shutil, "rmtree"):
            self.assertFalse(self.go((1, self.LOST)))
        self.assertTrue(os.path.isdir(self.mine) and os.path.isdir(self.other))

    def test_port_in_the_server(self):
        with mock.patch.object(config, "ACME_SERVER", f"https://{LO}:14000/dir"):
            self.assertFalse(self.go((1, self.LOST), (1, "x")))
        self.assertEqual((os.path.isdir(self.mine), os.path.isdir(self.other)), (True, False))

    def test_the_way_out_of_both_runs(self):
        """«С какого адреса выходит сам сервер» и токен Cloudflare — у обеих попыток."""
        tc.tlsconf.update(domain="panel.example.com", challenge="cloudflare", cf_token=tc.TOKEN)
        with mock.patch.object(srcnet, "source", return_value="198.51.100.7"), mock.patch.object(srcnet, "ConnectProxy") as px:
            px.return_value.__enter__.return_value.url = "http://127.0.0.1:5"
            self.assertFalse(self.go((1, self.LOST), (1, "x")))
        self.assertEqual([(x[2]["HTTPS_PROXY"], x[2]["CF_DNS_API_TOKEN"]) for x in self.runs], [("http://127.0.0.1:5", tc.TOKEN)] * 2)

    test_cloudflare = test_ip_or_no_token_is_port80 = test_settings_file_is_private = None       # это — в самом LegoTest


# ==================================================================================== «Проверка маршрута»: чем спросили имя
class ResolvedViaTest(unittest.TestCase):
    """Я4б.02: «DNS через «direct@198.51.100.7»» — у кого основной исходящий адрес дополнительный."""

    def test_three_kinds(self):
        st = panel.store.snapshot()
        uid = "uEXIT"
        up = {"id": uid, "num": 9, "name": "Финляндия"}
        for via, want in (("direct", {"$t": "out.direct", "p": {}}), (str(nftgen.Addr("198.51.100.7", 1)), {"$t": "out.direct_at", "p": {"addr": "198.51.100.7"}}),
                          ("up:" + uid, "Финляндия"), ("up:gone", "up:gone")):
            with mock.patch.object(panel.engine, "resolve_name", return_value=("142.250.1.1", via)), \
                    mock.patch.object(routing.store, "snapshot", return_value={**st, "upstreams": [up]}), \
                    mock.patch.object(panel.engine, "trace", return_value={"steps": [], "result": "direct", "effective": "direct"}):
                res = routing.trace(tc.Req({"ip": "google.com"}))
            m = json.loads(json.dumps(res["steps"][0], default=lambda m: m.to_json()))
            self.assertEqual((m["$t"], m["p"]["via"]), ("tr.resolved_via", want), via)


# ==================================================================================== два сервера — выходы друг друга
class LoopTest(unittest.TestCase):
    """Я11б.15: сервер выхода сам подключён сюда клиентом, и трафик этого клиента идёт к нему же. Окно не отмечает «Остальной трафик» само и
    говорит почему; карточка — когда так уже есть."""
    IP = "198.51.100.7"

    def state(self, *clients, ups=(), default="direct", balance=None):
        """Настоящий ответ /api/state демо-панели, а клиенты, выходы и «По умолчанию» — свои."""
        if not panel.engine.clients:
            panel.engine.reconcile()
        s = json.loads(json.dumps(api_state.get_state(tc.Req({})), default=lambda m: m.to_json()))
        row, now = next(c for c in s["clients"] if c.get("live")), s["now"]
        s["clients"] = [{**row, "public_key": f"k{i}", "name": n, "client": None, "ip": f"10.8.1.{i + 2}", "proto": proto, "enabled": True, "policy": {"outbound": "inherit", "rules_mode": "global", "rules": [], **dict(pol[:1] and pol[0])},
                         "live": ep and {**row["live"], "endpoint": ep, "handshake": now - age}} for i, (n, ep, age, proto, *pol) in enumerate(clients)]
        s["routing"] = {**s["routing"], "default": default, "rules": [], "balance": balance or {"on": False}, "protos": {}}
        return {**s, "protos_on": ["awg"], "groups": {}, "lists": [], "upstreams": list(ups)}

    def conf(self, ep=None, tail=""):
        return f"[Interface]\nPrivateKey = {'A' * 43}=\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = {'A' * 43}=\nEndpoint = {ep or self.IP + ':51820'}{tail}\nAllowedIPs = 0.0.0.0/0\n"

    def window(self, s, conf, after=""):
        """Новый выход: вставили конфиг → (отмечено ли «Остальной трафик», строка)."""
        return page(f'''await editUpstream(null); const a = $("#u-rdef").checked; set("#u-conf", {json.dumps(conf)}); {after}
          return [a, $("#u-rdef").checked, $("#u-loop").hidden ? "" : $("#u-loop").textContent];''', s, tab="exits")

    def test_the_window(self):
        s = self.state(("Москва", self.IP + ":40000", 20, "awg"), ("Телефон", "203.0.113.9:1", 20, "awg"))
        was, now, text = self.window(s, self.conf())
        self.assertEqual((was, now), (True, False))                                  # пока конфига нет — как раньше
        self.assertIn("«Москва»", text)
        self.assertNotIn(self.IP, text)                                              # адрес клиента панель не показывает
        self.assertEqual(self.window(s, self.conf(tail="   # дом"))[1], False)
        for what, conf in (("другой сервер", self.conf("198.51.100.77:51820")), ("имя", self.conf("vpn.example.com:51820")), ("похожий", self.conf("198.51.100.70:51820"))):
            self.assertEqual(self.window(s, conf)[1:], [True, ""], what)

    def test_who_does_not_count(self):
        one = ("Москва", self.IP + ":40000", 20, "awg")
        for what, cs in (("не в сети", [(one[0], one[1], 900, "awg")]), ("дом за роутером", [one, ("Телефон", self.IP + ":1234", 5, "wg")]),
                         ("ему выбрано «Напрямую»", [(*one, {"outbound": "direct"})]), ("…или другой выход", [(*one, {"outbound": "up:u7"})]),
                         ("своя балансировка", [(*one, {"outbound": "inherit", "balance": ["u7", "u8"]})]),
                         ("не подключался", [("Москва", None, 0, "awg")]), ("прокси без адреса", [("Москва", "", 5, "socks")])):
            self.assertEqual(self.window(self.state(*cs), self.conf())[1:], [True, ""], what)

    def test_the_choice_is_the_persons(self):
        """Отметил сам — отмечено и остаётся, строка — на виду; снял — снято."""
        s = self.state(("Москва", self.IP + ":40000", 20, "wg"))
        tick = 'const c = $("#u-rdef"); c.checked = true; c.fire("change"); set("#u-conf", $("#u-conf").value + " ");'
        _, now, text = self.window(s, self.conf(), tick)
        self.assertTrue(now and text)
        self.assertEqual(self.window(self.state(), self.conf(), tick.replace("true", "false"))[1:], [False, ""])

    def test_ipv6_and_socks(self):
        s = self.state(("Москва", "[2001:db8::7]:40000", 20, "awg"))
        self.assertEqual(self.window(s, self.conf("[2001:DB8::7]:51820"))[1], False)
        s = self.state(("Москва", self.IP + ":40000", 20, "awg"))
        got = page(f'''await editUpstream(null); set("#u-conf", "socks5://u:p@{self.IP}:1080"); return [$("#u-rdef").checked, $("#u-loop").hidden];''', s, tab="exits")
        self.assertEqual(got, [False, False])

    def test_several_protocols(self):
        s = self.state(("Москва", self.IP + ":40000", 20, "awg"))
        s["protos_on"] = ["awg", "wg"]
        got = page(f'''await editUpstream(null); const on = () => $$("#u-rdefs [data-pp]").map((x) => x.checked); const a = on();
          set("#u-conf", {json.dumps(self.conf())}); return [a, on()];''', s, tab="exits")
        self.assertEqual(got, [[True, True], [False, False]])

    UP = {"id": "u1", "num": 1, "name": "Москва-выход", "enabled": True, "fallback": "block", "version": "3.1", "endpoint": "vpn.example.com:51820", "refs": [], "quota_action": "notify",
          "health": {"state": "up", "healthy": True, "handshake_age": 5, "endpoint": IP + ":51820"}, "traffic": {"rx": 0, "tx": 0}, "total": {}}

    def card(self, lang="ru", **kw):
        up = {**self.UP, **kw.pop("up", {})}
        cs = kw.pop("clients", [("Москва", self.IP + ":40000", 20, "awg")])
        return page('return $$(".exit .warn-text").map((x) => x.textContent);', self.state(*cs, ups=[up], **kw), lang=lang, tab="exits")

    def test_the_card(self):
        """Сервер, вписанный именем, обратный выход, «По умолчанию» с «Маршрутизации»: окно о них не знает, карточка — видит."""
        for lang, words in (("ru", "по кругу"), ("en", "in circles"), ("zh", "循环"), ("fa", "دور خودش")):
            got = self.card(lang, default="up:u1")
            self.assertEqual(len(got), 1, lang)
            self.assertIn(words, got[0], lang)
            self.assertIn("Москва", got[0], lang)
        self.assertEqual(len(self.card(default="up:u1", up={"listen_port": 51999, "endpoint": ""})), 1)
        self.assertEqual(len(self.card(balance={"on": True, "skip": []})), 1)
        one = ("Москва", self.IP + ":40000", 20, "awg")
        for pol in ({"outbound": "up:u1"}, {"outbound": "inherit", "balance": ["u7", "u1"]}):                  # выбрано самому клиенту
            self.assertEqual(len(self.card(clients=[(*one, pol)])), 1, pol)

    def test_the_window_of_a_saved_exit(self):
        """Сохранённый: сервер вписан именем — адрес знает панель; конфиг заменили на другой сервер — смотрим на новый."""
        one = ("Москва", self.IP + ":40000", 20, "awg")
        conf = self.conf("vpn.example.com:51820")
        srv = f'return u.includes("/config") ? {json.dumps({"config": conf})} : {{}};'
        said = '$("#u-loop").hidden ? "" : $("#u-loop").textContent'
        for what, pol, n in (("как у всех", {}, 1), ("выбран этот выход", {"outbound": "up:u1"}, 1), ("выбран другой", {"outbound": "up:u7"}, 0)):
            got = page(f'await editUpstream("u1"); await wait(5); const a = {said}; set("#u-conf", {json.dumps(self.conf("198.51.100.77:51820"))}); return [a, {said}];',
                       self.state((*one, pol), ups=[self.UP]), srv=srv, tab="exits")
            self.assertEqual((bool(got[0]), got[1]), (bool(n), ""), what)

    def test_the_card_of_another_protocol(self):
        """«По умолчанию» у протоколов своё: в счёт — того, по которому подключён сам клиент."""
        for proto, n in (("awg", 0), ("wg", 1)):
            s = self.state(("Москва", self.IP + ":40000", 20, proto), ups=[self.UP])
            s["protos_on"] = ["awg", "wg"]
            s["routing"]["protos"] = {"wg": {"default": "up:u1", "rules": [], "balance": {"on": False}}}
            self.assertEqual(page('return $$(".exit .warn-text").length;', s, tab="exits"), n, proto)

    def test_the_card_is_quiet(self):
        one = ("Москва", self.IP + ":40000", 20, "awg")
        for what, kw in (("трафик клиента — не сюда", {}), ("ему выбрано «Напрямую»", {"default": "up:u1", "clients": [(*one, {"outbound": "direct"})]}),
                         ("и своя балансировка — мимо", {"default": "up:u1", "clients": [(*one, {"balance": ["u7"]})]}), ("выход выключен", {"default": "up:u1", "up": {"enabled": False, "endpoint": self.IP + ":51820", "health": {"state": "disabled"}}}),
                         ("не участвует в балансировке", {"balance": {"on": True, "skip": ["u1"]}}), ("клиентов с этого адреса нет", {"default": "up:u1", "clients": []})):
            self.assertEqual(self.card(**kw), [], what)


if __name__ == "__main__":
    unittest.main()
