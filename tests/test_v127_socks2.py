"""1.27.0, этап 2.4, часть 3б2: пользователи SOCKS5 через API (С33 — до окна клиента этапа 3.2). Пользователь — в файле
панели входа (socksbox.add_user: логин 8 и пароль 20 случайных знаков, адрес в подсети входа) и сразу у программы: файл её
настроек и reload (SocksTarget.sync — как «awg syncconf» у клиентов VPN). Переименование, выключение (руками, сроком и
лимитом — set_enabled_many), удаление и «Новый пароль» находят его по номеру на его сервере (_owner) и обрывают соединения
только его; проход по отпечатку файла в stats программы перечитывает, если reload не дошёл. Что ему нужно для подключения —
адрес, порт, логин, пароль, tg://socks и socks5h:// (адрес IPv6 — одной функцией awgserver.url_host). Выключатель — через
`PUT /api/server` с `socks` (поля «Сервера» — часть 4). Каждая защита — тестом, который краснеет при её поломке (проверено
ломкой: скрипт вне репозитория)."""
import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, config, protos, socksbox, socksinput, system, users  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_router as tr  # noqa: E402

NET = "10.8.3.0/24"
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
DNS, OWN = ["10.8.3.1"], ["203.0.113.5"]


class Req:
    def __init__(self, body):
        self.body = body

    def json(self, limit=None):
        return self.body


class FakeSocks(system.SocksTarget):
    """Работающий вход SOCKS5 на временной папке: файлы настоящие, sync — настоящий (socksbox.apply_users), программа —
    подделкой socksbox.control в тесте."""

    def __init__(self, hd):
        super().__init__(config.SOCKS_NAME, 41, hd, "s1")

    def gone(self):
        return False


def table(hd):
    with open(os.path.join(hd, socksbox.TABLE_NAME)) as f:
        return json.load(f)


def program_file(hd):
    with open(os.path.join(socksbox.run_dir(hd), socksbox.INPUT_CONF)) as f:
        return json.load(f)


class Base(unittest.TestCase):
    """Движок демо-панели, у его цели — вход SOCKS5 на временной папке (как у WgClientsTest — сервер WireGuard)."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        cls.panel = panel

    def setUp(self):
        e = self.panel.engine
        if e.target is None:
            e.target = e._fake
        self.e = e
        self.hd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.hd)
        p = mock.patch.object(config, "HOST_ROOT", "")
        p.start()
        self.addCleanup(p.stop)
        with open(os.path.join(self.hd, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        with open(os.path.join(self.hd, socksbox.TABLE_NAME), "w") as f:
            f.write("[]")
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, awgserver.parse(SCONF), DNS,
                                                               {"internet": True, "local": False}, OWN))
        self.srv = FakeSocks(self.hd)
        self.on(self.srv)
        self.addCleanup(self.on, None, None)
        self.ctl = mock.patch.object(socksbox, "control", return_value={"ok": True}).start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.drop_mine)
        self.mine = []

    def on(self, srv, net=NET):
        t = self.e.target
        t.socks, t.socks_net = srv, net
        t.socks_files = socksbox.files(self.hd) if net else None

    def drop_mine(self):
        def fn(st):
            for pk in self.mine:
                for k in ("clients", "limits", "chost", "keys", "await_first", "cps"):
                    (st.get(k) or {}).pop(pk, None)
                st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") not in self.mine}
        self.e.store.mutate(fn)

    def add(self, name="phone"):
        pk = self.e.srv.add_client(name, "socks")
        self.mine.append(pk)
        return pk

    def conf(self):
        return socksbox.read_conf(self.hd)

    def reloads(self):
        return [c for c in self.ctl.call_args_list if c.args[1] == {"op": "reload"}]


# ======================================================================================== создание
class AddTest(Base):
    def test_in_the_panel_file_with_a_random_login_and_password(self):
        pk = self.add("Анна")
        p = self.conf().peer(pk)
        login, pw = socksbox.login_of(p)
        self.assertRegex(login, r"\A[a-z0-9]{8}\Z")
        self.assertNotIn("Анна", login)                             # Р28: логин — не имя клиента
        self.assertRegex(pw, r"\A[A-Za-z0-9]{20}\Z")
        self.assertTrue(p.enabled)
        self.assertIn(ipaddress_of(p.ip), awgserver.parse(SCONF).network.network)
        self.assertNotEqual(p.ip, "10.8.3.1")                       # адрес «сервера» не получает никто
        self.assertTrue(awgconf_key(pk))
        rows = table(self.hd)
        self.assertEqual([r["userData"]["clientName"] for r in rows if r["clientId"] == pk], ["Анна"])

    def test_panel_file_only_for_root(self):
        self.add()
        self.assertEqual(os.stat(os.path.join(self.hd, socksbox.CONF_NAME)).st_mode & 0o777, 0o600)

    def test_program_gets_it_at_once(self):
        pk = self.add()
        login, pw = socksbox.login_of(self.conf().peer(pk))
        u = program_file(self.hd)["users"][login]
        self.assertEqual(u["addr"], self.conf().peer(pk).ip)
        self.assertEqual(u["hash"], socksinput.digest(u["salt"], pw.encode()))
        self.assertNotIn(pw, json.dumps(program_file(self.hd)))      # в контейнер — хеш, не пароль
        self.assertEqual(len(self.reloads()), 1)

    def test_program_settings_kept(self):
        """Серверы DNS, «Принимать подключения» и адреса сервера — как в файле программы (их сверяет проход)."""
        self.add()
        f = program_file(self.hd)
        self.assertEqual((f["dns"], f["accept"], f["own"], f["subnet"]),
                         (DNS, {"internet": True, "local": False}, OWN, NET))

    def test_no_vpn_key(self):
        pk = self.add()
        st = self.e.store.snapshot()
        self.assertNotIn(pk, st.get("keys", {}))
        self.assertIn(pk, st.get("await_first", {}))        # «подключился впервые» — по программе входа (этап 3.2, часть 5)
        self.assertTrue(any(v.get("pk") == pk for v in st.get("shares", {}).values()))   # личная ссылка — как у всех

    def test_listed_as_socks(self):
        pk = self.add()
        got = [c for c in self.e.srv.list_clients(self.e.target) if c["public_key"] == pk]
        self.assertEqual([(c["proto"], c["has_config"]) for c in got], [("socks", True)])

    def test_while_the_container_restarts_files_only(self):
        """Контейнер перезапускается (работающего входа нет, подсеть известна): пользователь — в файлы; программа не
        ответила — не ошибка (прочтёт файл при запуске)."""
        self.e.target.socks = None
        self.ctl.side_effect = FileNotFoundError(2, "no socket")
        pk = self.add()
        self.assertIsNotNone(self.conf().peer(pk))
        self.assertIn(socksbox.login_of(self.conf().peer(pk))[0], program_file(self.hd)["users"])

    def test_off_refused(self):
        self.on(None, None)
        with self.assertRaises(users.UserError) as c:
            self.e.srv.add_client("x", "socks")
        self.assertEqual(c.exception.msg.key, "srv.no_socks")
        self.assertEqual(self.conf().peers, [])

    def test_failed_write_leaves_no_link(self):
        self.shares = len(self.e.store.snapshot().get("shares", {}))
        with mock.patch.object(users.ServerManager, "_write", side_effect=OSError(28, "no space")):
            with self.assertRaises(OSError):
                self.e.srv.add_client("x", "socks")
        self.assertEqual(self.conf().peers, [])
        self.assertEqual(len(self.e.store.snapshot().get("shares", {})), self.shares)    # личной ссылки без него нет


def ipaddress_of(ip):
    import ipaddress
    return ipaddress.ip_address(ip)


def awgconf_key(pk):
    from app import awgconf
    return bool(awgconf.KEY_RE.match(pk))


# ======================================================================================== кто он и что с ним
class OwnerTest(Base):
    def test_rename_on_its_own_server(self):
        pk = self.add("a")
        self.e.srv.update_client(pk, name="b")
        rows = table(self.hd)
        self.assertEqual([r["userData"]["clientName"] for r in rows if r["clientId"] == pk], ["b"])

    def test_switched_off_is_cut(self):
        pk = self.add()
        login = socksbox.login_of(self.conf().peer(pk))[0]
        n = len(self.reloads())
        self.e.srv.update_client(pk, enabled=False)
        self.assertFalse(self.conf().peer(pk).enabled)
        self.assertNotIn(login, program_file(self.hd)["users"])
        self.assertEqual(len(self.reloads()), n + 1)
        self.e.srv.update_client(pk, enabled=True)
        self.assertIn(login, program_file(self.hd)["users"])

    def test_terms_and_limits_switch_it_off_once(self):
        a, b = self.add("a"), self.add("b")
        n = len(self.reloads())
        self.assertEqual(self.e.srv.set_enabled_many({a: False, b: False}), {a, b})
        self.assertEqual([p.enabled for p in self.conf().peers], [False, False])
        self.assertEqual(program_file(self.hd)["users"], {})
        self.assertEqual(len(self.reloads()), n + 1)                # одна запись и один reload на сервер

    def test_deleted_is_cut_and_forgotten(self):
        pk = self.add()
        login = socksbox.login_of(self.conf().peer(pk))[0]
        self.e.store.mutate(lambda st: st["clients"].__setitem__(pk, {"outbound": "block", "rules_mode": "inherit"}))
        seen = []
        self.ctl.side_effect = lambda hd, msg, fds=(): seen.append(
            self.e.store.peek(lambda st: pk in st["clients"])) or {"ok": True}
        self.e.srv.delete_client(pk)
        self.assertIsNone(self.conf().peer(pk))
        self.assertNotIn(login, program_file(self.hd)["users"])
        # программа обрывает его, пока его личные настройки ещё в силе: иначе миг по общим правилам («Блокировать» его)
        self.assertEqual(seen, [True])
        st = self.e.store.snapshot()
        self.assertNotIn(pk, st["clients"])
        self.assertFalse(any(v.get("pk") == pk for v in st.get("shares", {}).values()))

    def test_others_not_cut(self):
        """Соль нетронутого пользователя остаётся: новая соль — «другой пароль», программа оборвала бы и его."""
        a, b = self.add("a"), self.add("b")
        la, lb = (socksbox.login_of(self.conf().peer(x))[0] for x in (a, b))
        before = program_file(self.hd)["users"][lb]
        self.e.srv.update_client(a, enabled=False)
        self.assertEqual(program_file(self.hd)["users"][lb], before)
        self.assertNotIn(la, program_file(self.hd)["users"])

    def test_vpn_clients_still_found(self):
        """Сервер SOCKS5 в поиске не мешает клиентам AmneziaWG (и не читается — тоже)."""
        pk = self.e.srv.add_client("vpn")
        self.mine.append(pk)
        self.assertIs(self.e.srv._owner(pk), system.server_of(self.e.target))
        os.unlink(os.path.join(self.hd, socksbox.CONF_NAME))
        self.assertIs(self.e.srv._owner(pk), system.server_of(self.e.target))
        self.e.srv.delete_client(pk)

    def test_switched_off_server_users_not_found(self):
        pk = self.add()
        self.on(None, None)
        with self.assertRaises(users.UserError) as c:
            self.e.srv.update_client(pk, enabled=False)
        self.assertEqual(c.exception.msg.key, "err.not_found")
        self.assertTrue(self.conf().peer(pk).enabled)


# ======================================================================================== новый пароль
class PasswordTest(Base):
    def test_new_password_cuts_only_him(self):
        a, b = self.add("a"), self.add("b")
        la, lb = (socksbox.login_of(self.conf().peer(x))[0] for x in (a, b))
        old_pw = socksbox.login_of(self.conf().peer(a))[1]
        prog = program_file(self.hd)["users"]
        n = len(self.reloads())
        got = self.e.srv.socks_password(a)
        self.assertEqual(got["login"], la)
        self.assertNotEqual(got["password"], old_pw)
        self.assertRegex(got["password"], r"\A[A-Za-z0-9]{20}\Z")
        self.assertEqual(socksbox.login_of(self.conf().peer(a)), (la, got["password"]))
        now = program_file(self.hd)["users"]
        self.assertEqual(now[la]["hash"], socksinput.digest(now[la]["salt"], got["password"].encode()))
        self.assertNotEqual(now[la], prog[la])
        self.assertEqual(now[lb], prog[lb])
        self.assertEqual(len(self.reloads()), n + 1)

    def test_only_socks_users(self):
        pk = self.e.srv.add_client("vpn")
        self.mine.append(pk)
        with self.assertRaises(users.UserError):
            self.e.srv.socks_password(pk)
        self.e.srv.delete_client(pk)

    def test_unknown(self):
        with self.assertRaises(users.UserError) as c:
            self.e.srv.socks_password("A" * 43 + "=")
        self.assertEqual(c.exception.msg.key, "err.not_found")


# ======================================================================================== что ему нужно для подключения
class ConfigTest(Base):
    def test_login_password_and_links(self):
        pk = self.add()
        self.e.store.mutate(lambda st: st["settings"].__setitem__("client_host", "vpn.example.com"))
        self.addCleanup(self.e.store.mutate, lambda st: st["settings"].pop("client_host", None))
        login, pw = socksbox.login_of(self.conf().peer(pk))
        got = self.e.srv.client_config(pk)
        self.assertEqual((got["proto"], got["server"], got["port"], got["login"], got["password"]),
                         ("socks", "vpn.example.com", 4777, login, pw))
        self.assertIsNone(got["conf"])
        self.assertEqual(got["link"], f"tg://socks?server=vpn.example.com&port=4777&user={login}&pass={pw}")
        self.assertEqual(got["url"], f"socks5h://{login}:{pw}@vpn.example.com:4777")

    def test_ipv6_one_function(self):
        self.assertEqual(socksbox.tg_link("2001:db8::7", 4777, "a", "b"),
                         "tg://socks?server=2001%3Adb8%3A%3A7&port=4777&user=a&pass=b")
        self.assertEqual(socksbox.proxy_url("2001:db8::7", 4777, "a", "b"), "socks5h://a:b@[2001:db8::7]:4777")
        self.assertEqual(awgserver.url_host("2001:db8::7"), "[2001:db8::7]")
        self.assertEqual(awgserver.url_host("[2001:db8::7]", brackets=False), "2001:db8::7")
        self.assertEqual(awgserver.url_host("vpn.example"), "vpn.example")
        self.assertEqual(awgserver.url_host("203.0.113.5"), "203.0.113.5")

    def test_vpn_endpoint_through_it(self):
        sc = awgserver.parse("[Interface]\nPrivateKey = x\nAddress = 10.8.1.0/24\nListenPort = 51820\n")
        prof = awgserver.ClientProfile(host="2001:db8::7", port=51820, server_pub="s", dns=[], mtu=1376, keepalive="25")
        conf = awgserver.client_conf(sc, prof, awgserver.Peer("p", "", "10.8.1.2/32"), "k", None)
        self.assertIn("Endpoint = [2001:db8::7]:51820\n", conf)

    def test_signs_in_a_password_do_not_break_links(self):
        link = socksbox.tg_link("vpn.example", 1, "u&x", "p=1&q#")
        self.assertEqual(link, "tg://socks?server=vpn.example&port=1&user=u%26x&pass=p%3D1%26q%23")
        self.assertEqual(socksbox.proxy_url("vpn.example", 1, "u@", "p:/"), "socks5h://u%40:p%3A%2F@vpn.example:1")

    def test_personal_page_and_bot_show_no_vpn_config(self):
        """Личная страница и бот дают пользователю SOCKS5 его ссылку, а не конфиг VPN (этап 3.2, часть 5; подробно — test_v127_s32h)."""
        from app.api import clients
        pk = self.add()
        tok = next(k for k, v in self.e.store.snapshot()["shares"].items() if v.get("pk") == pk)
        self.e.clients = self.e.srv.list_clients(self.e.target)
        d = clients.share_info(tok)
        self.assertEqual((d["config"]["proto"], d["config"]["conf"], d["has_config"]), ("socks", None, True))


# ======================================================================================== программа и проход
class ApplyTest(unittest.TestCase):
    def setUp(self):
        self.hd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.hd)
        p = mock.patch.object(config, "HOST_ROOT", "")
        p.start()
        self.addCleanup(p.stop)

    def test_no_program_file_nothing(self):
        """Файла программы ещё нет — его напишет проход до запуска (ensure) со всеми настройками; sync не выдумывает их."""
        with mock.patch.object(socksbox, "control") as ctl:
            self.assertFalse(socksbox.apply_users(self.hd, awgserver.parse(SCONF)))
        ctl.assert_not_called()
        self.assertFalse(os.path.exists(os.path.join(socksbox.run_dir(self.hd), socksbox.INPUT_CONF)))

    def test_program_not_answering_is_not_an_error(self):
        sc = awgserver.parse(SCONF)
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, sc, DNS, None, OWN))
        socksbox.add_user(sc)
        with mock.patch.object(socksbox, "control", side_effect=ConnectionRefusedError(111, "refused")):
            self.assertTrue(socksbox.apply_users(self.hd, sc))
        self.assertEqual(len(program_file(self.hd)["users"]), 1)

    def test_same_users_no_reload(self):
        sc = awgserver.parse(SCONF)
        socksbox.add_user(sc)
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, sc, DNS, None, OWN))
        with mock.patch.object(socksbox, "control") as ctl:
            self.assertFalse(socksbox.apply_users(self.hd, sc))
        ctl.assert_not_called()

    def test_digest_is_the_programs(self):
        """Отпечаток панели — тот же, что у программы: sha256 файла как он есть на диске."""
        sc = awgserver.parse(SCONF)
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, sc, DNS, None, OWN))
        path = os.path.join(socksbox.run_dir(self.hd), socksbox.INPUT_CONF)
        with open(path, "rb") as f:
            want = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(socksbox.conf_sum(self.hd), want)
        self.assertEqual(socksinput.load_conf(path).sum, want)
        self.assertIsNone(socksbox.conf_sum(self.hd + "-none"))


class StatsDigestTest(unittest.TestCase):
    def test_stats_names_the_file_in_force(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "input.json")
        socksinput.write_config(path, socksinput.build_config([], NET, DNS))
        srv = socksinput.Server.__new__(socksinput.Server)
        srv.conf = socksinput.load_conf(path)
        with open(path, "rb") as f:
            self.assertEqual(srv.conf.sum, hashlib.sha256(f.read()).hexdigest())
        srv.conf_path = path
        srv.users, srv.sessions, srv.st = srv.conf.users, set(), {"reloads": 0, "dropped": 0}
        srv.binds, srv.pipes = {}, socksinput.Pipes()          # сопоставления UDP и запас каналов (часть 6в2)
        socksinput.write_config(path, socksinput.build_config(
            [{"login": "aaaa1111", "password": "p" * 20, "addr": "10.8.3.2"}], NET, DNS))
        srv.reload()
        with open(path, "rb") as f:
            self.assertEqual(srv.conf.sum, hashlib.sha256(f.read()).hexdigest())
        with mock.patch.object(srv, "_day_prune"), mock.patch.object(srv, "ports", return_value=[]):
            srv.fail_hours, srv.fail_addrs, srv.waiting, srv.tcp, srv.udp = [], {}, {}, {}, {}
            self.assertEqual(srv.stats()["conf"], srv.conf.sum)


class CutIsResetTest(unittest.TestCase):
    """Обрыв пользователя — сброс (RST), а не обычное закрытие: то, что уже ждёт в очереди к нему, не досылается, и приложение
    видит обрыв сразу (настоящие сокеты: сервер входа из test_v127_socks)."""

    def setUp(self):
        import test_v127_socks as ts
        self.ts = ts
        self.base = type("B", (ts.Base,), {"runTest": lambda self: None})()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)

    def test_removed_user_gets_a_reset(self):
        b = self.base
        a, _ = self.ts.connect(b.port, "anna", "pw-anna-1234567890ab", self.ts.SITE, b.echo.port)
        self.assertEqual(b.roundtrip(a), b"hello")
        b.box.write(b.cfg({"bot": b.USERS["bot"]}))
        a.settimeout(3)
        with self.assertRaises(ConnectionResetError):
            a.recv(1)
        a.close()

    def test_unticked_accept_gets_a_reset(self):
        b = self.base
        a, _ = self.ts.connect(b.port, "anna", "pw-anna-1234567890ab", self.ts.SITE, b.echo.port)
        self.assertEqual(b.roundtrip(a), b"hello")
        b.box.write(b.cfg(accept={"internet": True, "local": False}))     # клиент теста — с петли: «локальный»
        a.settimeout(3)
        with self.assertRaises(ConnectionResetError):
            a.recv(1)
        a.close()

    def test_a_normal_end_is_not_a_reset(self):
        """Своё соединение закрыл сам клиент — обычное закрытие и с той стороны (сброс — только у обрыва)."""
        b = self.base
        a, _ = self.ts.connect(b.port, "anna", "pw-anna-1234567890ab", self.ts.SITE, b.echo.port)
        self.assertEqual(b.roundtrip(a), b"hello")
        a.shutdown(socket.SHUT_WR)
        a.settimeout(3)
        self.assertEqual(a.recv(1), b"")
        a.close()


class PassDigestTest(unittest.TestCase):
    """Проход сверяет по stats, тот ли файл у программы в силе: reload после записи пользователей мог не дойти
    (программа перезапускалась) — удалённый или выключенный не остаётся с доступом."""

    def setUp(self):
        self.hd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.hd)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "HOST_ROOT", "")):
            p.start()
            self.addCleanup(p.stop)
        with open(os.path.join(self.hd, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF)
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, awgserver.parse(SCONF), DNS, None, OWN))
        self.t, self.e = tr.FakeRouter(tr.FakeSrv(own=True)), tr.eng()
        self.srv = FakeSocks(self.hd)
        self.t.socks, self.t.socks_net = self.srv, NET
        self.e._socks_guarded = self.srv.key
        self.e._socks_fw_ok = True          # файрвол порта стоит (этап 2.4, часть 4: без него порт не передаётся)
        self.e.ruleset = f"... {NET} ..."

    def run_pass(self, conf):
        stats = {"tcp": [4777], "udp": [4777], "conf": conf}
        with mock.patch.object(socksbox, "control", return_value=stats) as ctl, \
                mock.patch.object(socksbox, "hand_port", return_value={"ok": True}):
            self.e._sync_socks_port(self.t)
        return [c.args[1] for c in ctl.call_args_list]

    def test_other_file_reloaded(self):
        self.assertEqual(self.run_pass("0" * 64), [{"op": "stats"}, {"op": "reload"}])

    def test_same_file_left(self):
        self.assertEqual(self.run_pass(socksbox.conf_sum(self.hd)), [{"op": "stats"}])


# ======================================================================================== API
class ApiTest(Base):
    def setUp(self):
        super().setUp()
        from app.api import clients, server
        self.clients, self.server = clients, server

    def test_add_answers_login_and_password(self):
        got = self.clients.add_user(Req({"name": "tg", "proto": "socks"}))
        self.mine.append(got["public_key"])
        p = self.conf().peer(got["public_key"])
        self.assertEqual((got["login"], got["password"]), socksbox.login_of(p))
        self.assertEqual(got["port"], 4777)
        self.assertTrue(got["link"].startswith("tg://socks?"))

    def test_unknown_protocol(self):
        with self.assertRaises(HTTPError) as c:
            self.clients.add_user(Req({"name": "x", "proto": "ikev2"}))
        self.assertEqual(c.exception.code, 400)

    def test_new_password(self):
        got = self.clients.add_user(Req({"name": "tg", "proto": "socks"}))
        self.mine.append(got["public_key"])
        new = self.clients.socks_password(Req({}), got["public_key"])
        self.assertEqual(new["login"], got["login"])
        self.assertNotEqual(new["password"], got["password"])

    def test_personal_rules_like_a_vpn_client(self):
        """Личный выход и правила — тем же `PUT /api/clients/<номер>`, что у клиента VPN: по адресу в маршрутизаторе."""
        got = self.clients.add_user(Req({"name": "tg", "proto": "socks"}))
        pk = got["public_key"]
        self.mine.append(pk)
        self.e.clients = self.e.srv.list_clients(self.e.target)
        with mock.patch.object(self.e, "trigger"):
            self.clients.put_client(Req({"outbound": "block", "rules_mode": "inherit"}), pk)
        self.assertEqual(self.e.store.snapshot()["clients"][pk]["outbound"], "block")


class SwitchApiTest(unittest.TestCase):
    """Выключатель SOCKS5 через `PUT /api/server` (часть 3б2; поля «Сервера» — часть 4, tests/test_v127_socks5.py)."""

    @classmethod
    def setUpClass(cls):
        from app import panel
        from app.api import server
        cls.panel, cls.server = panel, server

    def setUp(self):
        self.e = self.panel.engine
        self.addCleanup(self.e.store.mutate, lambda st: st["settings"].pop("socks", None))

    def put(self, body):
        with mock.patch.object(self.e, "trigger"):
            return self.server.put_server(Req(body))

    def test_on_and_off(self):
        sync = mock.Mock()
        with mock.patch.object(self.e, "_sync_socks_input", sync, create=True):
            self.assertTrue(self.put({"socks": {"on": True}})["socks"]["on"])
            self.assertTrue(protos.is_on(self.e.store.snapshot(), "socks"))
            self.assertFalse(self.put({"socks": {"on": False}})["socks"]["on"])
        self.assertFalse(protos.is_on(self.e.store.snapshot(), "socks"))
        self.assertEqual(sync.call_count, 2)                     # выключили — вход остановлен до ответа

    def test_bad_fields_refused(self):
        """Поля не его набора (MTU, keepalive, «видят друг друга» — у прокси их нет, Р26), неверный выключатель, блок не
        словарём — ошибка, и ничего не включено."""
        for body in ({"socks": {"on": True, "client_mtu": 1280}}, {"socks": {"client_keepalive": "25"}},
                     {"socks": {"on": True, "client_to_client": True}}, {"socks": {"on": "yes"}}, {"socks": True}):
            with self.assertRaises(HTTPError, msg=body) as c:
                self.put(body)
            self.assertEqual(c.exception.code, 400)
        self.assertFalse(protos.is_on(self.e.store.snapshot(), "socks"))

    def test_bad_switch_saves_nothing_else(self):
        """Неверный блок socks вместе с другими полями — отказ до записи чего-либо."""
        with mock.patch.object(self.server, "_put_server") as ps:
            for body in ({"socks": {"client_mtu": 1}, "client_dns": ["1.1.1.1"]}, {"socks": {"x": 1}, "client_dns": []}):
                with self.assertRaises(HTTPError, msg=body):
                    self.put(body)
        ps.assert_not_called()
        with mock.patch.object(self.e.srv, "update_server") as us:
            with self.assertRaises(HTTPError):
                self.put({"socks": {"on": "x"}, "client_dns": ["1.1.1.1"]})
        us.assert_not_called()

    def test_question_first(self):
        """Вместе с полями, о которых панель спрашивает, выключатель ждёт ответа: «спросить» не меняет ничего."""
        with mock.patch.object(self.e.srv, "update_server", return_value={"confirm": {"x": 1}}):
            self.assertEqual(self.put({"socks": {"on": True}, "client_dns": ["1.1.1.1"], "confirm": False}),
                             {"confirm": {"x": 1}})
        self.assertFalse(protos.is_on(self.e.store.snapshot(), "socks"))


if __name__ == "__main__":
    unittest.main()
