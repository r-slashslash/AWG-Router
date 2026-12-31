"""Исправления проверки Я, чат 3б — маскировка и порты сервера (Я6а.01, 04, 08, 10, 11, 15, 18, 20, Я6б.15, Я0.02). Каждый тест красный без
своего исправления. Что берёт AmneziaWG, а что нет, — по таблице настоящих amneziawg-go и модуля ядра (проверка Я, часть 6а)."""
import json
import os
import shutil
import subprocess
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

import fakecmd  # noqa: E402
import node_page  # noqa: E402
import test_v119 as t119  # noqa: E402
import test_v127_p4 as p4  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s43 as s43  # noqa: E402
import test_v127_ya1 as ya1  # noqa: E402
import test_v127_ya3a as ya3a  # noqa: E402
from app import awgserver, checks, config, cps, system, users, wginput  # noqa: E402
from app.api import server as server_api  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.store import Store  # noqa: E402

KEY, ANNA, HPK, ODD = "A" * 42 + "E=", "B" * 42 + "E=", "C" * 42 + "E=", "C" * 42 + "B="      # ODD — лишние биты последнего знака не нули
NAME, DIR, CONF = "amnezia-awg2", "/opt/amnezia/awg", "/opt/amnezia/awg/awg0.conf"
NEW = {"Jc": "4", "Jmin": "10", "Jmax": "50", "S1": "12", "S2": "12", "S3": "12", "S4": "12", "H1": "1", "H2": "2", "H3": "3", "H4": "4",
       "HeaderProtectionKey": HPK, "RandomTrailers": "on"}
OLD = {"Jc": "5", "Jmin": "10", "Jmax": "50", "S1": "40", "S2": "80", "H1": "1111", "H2": "2222", "H3": "3333", "H4": "4444"}      # AmneziaWG 1.5


def text(params, port=4242):
    """Файл сервера с такой маскировкой и одним клиентом."""
    sc = awgserver.ServerConf([("PrivateKey", KEY), ("Address", "10.8.1.0/24"), ("ListenPort", str(port))])
    for k, v in params.items():
        sc.set(k, v)
    sc.peers.append(awgserver.Peer(ANNA, "", "10.8.1.2/32"))
    return sc.render()


# --------------------------------------------------------------------- Я6а.01, 08, 20: что AmneziaWG не возьмёт, не берёт и панель
class ParamsTest(unittest.TestCase):
    # маскировка целиком, как её сверяют вместе с сохранённой: что поменяли → ключ ошибки и её поле (None — берут и сервер, и панель)
    TABLE = [({}, None), ({"Jmax": ""}, ("srv.jmin_jmax", "Jmax")), ({"Jmin": "60", "Jmax": ""}, ("srv.jmin_jmax", "Jmax")), ({"Jmin": "51"}, ("srv.jmin_jmax", "Jmax")),
             ({"Jmin": "50"}, None), ({"Jmin": ""}, None), ({"Jmin": "0", "Jmax": "0"}, None), ({"Jmin": "0", "Jmax": ""}, None), ({"Jmin": "", "Jmax": ""}, None),
             ({"Jmin": "1280", "Jmax": "1280"}, None), ({"Jmax": "1281"}, ("srv.jmax_big", "Jmax")),
             ({"S1": "11"}, ("srv.s_min", "S1")), ({"S2": "0"}, ("srv.s_min", "S2")), ({"S3": ""}, ("srv.s_min", "S3")), ({"S4": "5"}, ("srv.s_min", "S4")),
             ({"S1": "", "S2": "", "S3": "", "S4": ""}, ("srv.s_min", "S1")), ({"S4": "0", "HeaderProtectionKey": ""}, None),
             ({"H1": ""}, None), ({"H1": "", "H2": "1"}, ("srv.h_overlap", None)), ({"H2": "3", "H3": ""}, ("srv.h_overlap", None)), ({"H4": "", "H3": "4"}, ("srv.h_overlap", None)),
             ({"H1": "", "H2": "", "H3": "", "H4": ""}, None), ({"H1": "0"}, None), ({"H1": "10-20", "H2": "20-30"}, ("srv.h_overlap", None)), ({"H1": "10-20", "H2": "21-30"}, None),
             ({"H1": "4294967295"}, None), ({"H1": "4294967296"}, ("srv.bad_range", "H1")), ({"RekeyTimeout": "65536"}, ("srv.bad_range", "RekeyTimeout")),
             ({"HeaderProtectionKey": ODD}, ("srv.bad_key", "HeaderProtectionKey")), ({"HeaderProtectionKey": "A" * 43 + "="}, None),
             ({"I1": "<R 10>"}, ("srv.cps_tag", "I1")), ({"I2": "x"}, ("srv.cps_text", "I2")), ({"I3": "<c>"}, ("srv.cps_unsupported", "I3")), ({"I4": "<b 0xA>"}, ("srv.cps_hex", "I4")),
             ({"I5": "<r 0>"}, ("srv.cps_num", "I5")), ({"I1": "<r 1400><r 1>"}, ("srv.cps_size", "I1"))]

    def test_what_the_server_refuses(self):
        for change, want in self.TABLE:
            p = {**dict.fromkeys(awgserver.PARAM_ORDER, ""), **NEW, **change}
            with self.subTest(change):
                try:
                    awgserver.validate_params(p)
                    got = None
                except awgserver.ServerConfError as e:
                    got = e.msg.key, (server_api.server_field(e.msg) or "").removeprefix("params.") or None
                self.assertEqual(got, want)

    def test_what_it_says(self):
        for p, said in (({"S1": "11", "HeaderProtectionKey": HPK}, "srv.s_min key=S1 min=12"), ({"S1": "65001"}, "srv.int_max key=S1 max=65000"), ({"Jmin": "65536"}, "srv.bad_int key=Jmin"),
                        ({"Jc": "²"}, "srv.bad_int key=Jc"), ({"H1": "5", "H3": "5"}, "srv.h_overlap a=H1 b=H3"), ({"RekeyTimeout": "7-3"}, "srv.bad_range key=RekeyTimeout"), ({"H2": "x"}, "srv.bad_range key=H2"),
                        ({"RandomTrailers": "yes"}, "srv.bad_bool key=RandomTrailers"), ({"I1": "<t>" * 2667}, "srv.bad_junk key=I1"), ({"Nope": "1"}, "srv.bad_param key=Nope"), ({"S1": "20", "S2": "76"}, "srv.s1_s2")):
            with self.assertRaises(awgserver.ServerConfError) as cm:
                awgserver.validate_params(p)
            self.assertEqual(str(cm.exception.msg), said)

    def test_the_tab_sends_only_what_was_changed(self):
        """Одно поле без остальных — не «пустые остальные»: с сохранёнными его сверяют потом."""
        for p in ({"Jmin": "20"}, {"S1": "5"}, {"H2": "1"}, {"HeaderProtectionKey": HPK}, {"Jmax": ""}, {"S4": ""}, {"Jmin": "65535"}, {"S1": "65000", "S2": ""}, {"S1": "", "S2": "56"}):
            self.assertEqual(awgserver.validate_params(p), p)

    def test_what_the_panel_makes_itself(self):
        for hp in (True, False):
            for _ in range(50):
                p = awgserver.generate_params(hp)
                self.assertEqual(awgserver.validate_params({**dict.fromkeys(awgserver.PARAM_ORDER, ""), **p}), {**dict.fromkeys(awgserver.PARAM_ORDER, ""), **p})
        seq = [15, 71, 20, 30, 5, 16, 1]            # S1 + 56 = S2 — размеры рукопожатия и ответа совпали бы: другая пара
        with mock.patch.object(awgserver, "_rng", side_effect=lambda lo, hi: seq.pop(0)):
            p = awgserver.generate_params(False)
        self.assertEqual((p["S1"], p["S2"]), ("20", "30"))

    def test_an_empty_value_is_no_line_at_all(self):
        """«Jmax = » без значения awg не берёт: сервер не запустился бы."""
        self.assertEqual(awgserver.validate_params({"Jmax": None, "Jmin": " "}), {"Jmax": "", "Jmin": ""})
        sc = awgserver.parse("[Interface]\nJmin = 8\n")
        for k in ("Jmin", "Jmax", "I1"):
            sc.set(k, "")
        self.assertNotRegex(sc.render(), "Jm|I1")

    def test_words(self):
        self.assertEqual(awgserver.validate_params({"RandomTrailers": "0", "DisableCookies": "TRUE"}), {"RandomTrailers": "off", "DisableCookies": "on"})


# ------------------------------------------------------------------------------------------------ контейнер, чьи файлы живут в его процессе
class Docker(fakecmd.Docker):
    """Файлы работающего контейнера видны по его процессу (/proc/<pid>/root), остановленного — только через Docker. takes(маскировка) —
    берёт ли её AmneziaWG этого контейнера; dies — не взял: падает весь контейнер, а не один интерфейс."""
    root, takes, dies = "", staticmethod(lambda p: True), False

    def start(self, c):
        ok = c["name"] != NAME or self.takes(awgserver.parse(c["files"][CONF]).params())
        c["comes"] = "up" if ok else "down"
        self.starts.append(awgserver.parse(c["files"][CONF]).params() if c["name"] == NAME else None)
        super().start(c)
        for p, s in c["files"].items():
            os.makedirs(os.path.dirname(f"{self.root}/{c['pid']}{p}"), exist_ok=True)
            with open(f"{self.root}/{c['pid']}{p}", "w", encoding="utf-8") as f:
                f.write(s)
        if not ok and self.dies:
            self.stop(c)

    def stop(self, c):
        d = f"{self.root}/{c['pid']}"
        if c["pid"]:
            c["files"] = {f"{base}/{n}".removeprefix(d): p4.read(f"{base}/{n}") for base, _, names in os.walk(d) for n in names}
            shutil.rmtree(d)
        super().stop(c)


class MaskBase(ya1.DockerFixture):
    def setUp(self):
        super().setUp()
        Docker.root, Docker.starts = self.dir(), []
        self.d = Docker(self.d.machine)
        self.e = tr.eng()
        self.e.lock, self.e.trigger, self.e.dns_state = mock.MagicMock(), mock.Mock(), {}
        self.e.store = Store(os.path.join(self.data, "state.json"))
        self.m = self.e.srv = users.ServerManager(self.e)
        for obj, name, new in ((system, "_UnixHTTP", self.d.conn), (system.Target, "host_path", lambda s, p: f"{Docker.root}/{s.pid}{p}"),
                               (config, "DRY_RUN", False), (wginput, "udp_ports_in_use", lambda *a: set())):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)

    def dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return d

    def server(self, params=NEW, own=True, running=True):
        """Контейнер сервера: свой (его start.sh ставит стража) или поставленный не панелью (None — и без start.sh)."""
        files = {CONF: text(params), DIR + "/clientsTable": "[]", **({"/opt/amnezia/start.sh": "awgr-guard" if own else "awg-quick up"} if own is not None else {})}
        if own:
            files[DIR + "/awgr-guard-awg0.nft"] = "table ip awgr_guard {}"
        self.d.cs.clear()
        self.d.starts.clear()
        c = self.d.add(NAME, ports=[4242], files=files, running=running)
        self.e.target = t = system.ContainerTarget(NAME, c["pid"], "awg0", CONF, "x")
        return t

    def has(self):
        """→ (маскировка в файле контейнера, работает ли сервер)."""
        c = self.d.get(NAME)
        s = p4.read(f"{Docker.root}/{c['pid']}{CONF}") if c["pid"] else c["files"][CONF]
        return awgserver.parse(s).params(), bool(c["pid"]) and "awg0" in self.d.machine.nets[c["pid"]].links

    def save(self, **params):
        """→ «Сохранить» на вкладке: ключ ошибки или ответ."""
        try:
            return self.m.update_server({"params": params})
        except (users.UserError, awgserver.ServerConfError) as e:
            return e.msg.key


# ----------------------------------------------------------------------- Я6а.04: «панель вернула прежние настройки» — и вправду вернула
class PutBackTest(MaskBase):
    def test_previous_settings_are_back(self):
        """Сервер не взял значение. Перезапущенный контейнер — другой процесс: файл по прежнему пути не писался, и сервер второй раз
        запускали с тем же негодным, а панель говорила «вернула прежние»."""
        for own in (True, False):
            for dies in (False, True):
                with self.subTest(own=own, dies=dies):
                    self.d.takes, self.d.dies = lambda p: p["S4"] != "1500", dies
                    self.server(own=own)
                    self.assertEqual(self.save(S4="1500"), "srv.restart_failed")
                    self.assertEqual(self.has(), (NEW, True))
                    self.assertEqual([p["S4"] for p in self.d.starts], ["12", "1500", "12"])

    def test_a_file_that_can_not_be_reached(self):
        """Docker пропал посреди перезапуска: ошибка та же, а не внутренняя."""
        self.server()
        self.d.takes, self.d.dies = lambda p: p["S4"] != "1500", True
        real = self.d.stop
        self.d.stop = lambda c: (real(c), len(self.d.starts) > 1 and self.d.cs.remove(c))
        self.assertEqual(self.save(S4="1500"), "srv.restart_failed")

    def test_what_goes_back(self):
        """Файла клиентов на сервере могло не быть, конфиг мог не прочитаться: назад — только то, что было."""
        t = mock.Mock(conf_path="c", clients_table_path="t")
        for conf, rows, want in (("C", "R", [mock.call.write_files([("c", "C", 0o600), ("t", "R", 0o644)])]), ("C", None, [mock.call.write_file("c", "C")]),
                                 (None, "R", [mock.call.write_file("t", "R", 0o644)]), (None, None, [])):
            t.reset_mock()
            self.m._put_back(t, conf, rows)
            self.assertEqual(t.mock_calls, want)

    def test_wireguard_is_somewhere_else(self):
        """Файлы контейнера WireGuard — в другой папке: искать их, как у AmneziaWG, нельзя."""
        t = system.WgTarget("awg-router-wg", 7777, "awgw0", DIR + "/awgw0.conf", "x")
        with mock.patch.object(system, "awg_off_container") as other, mock.patch.object(system.WgTarget, "gone", lambda s: True), mock.patch.object(self.m, "_alive", lambda s: s):
            self.assertIs(self.m._after_restart(t), t)
        other.assert_not_called()

    def test_a_change_on_the_fly_that_did_not_go(self):
        """awg отказал на ходу, а контейнер тем временем перезапустили: файл — прежний, клиент не «удалён» только в файле."""
        t = self.server()
        real = self.d.machine.run

        def run(cmd, **kw):
            if "syncconf" in cmd:
                self.d.stop(self.d.get(NAME))
                self.d.start(self.d.get(NAME))
            return real(cmd, **kw)
        with mock.patch.object(system, "run", run), self.assertRaises(system.SysError):
            self.m._write(t, awgserver.parse(text({**NEW, "Jc": "9"})), [])
        self.assertEqual(self.has(), (NEW, True))


# ---------------------------------------------------------- Я6а.01: сервер не запустился — вкладка, где это лечится, лечит
class ServerIsDownTest(MaskBase):
    def test_the_cure_is_on_the_tab(self):
        """Jmax стёрли раньше, после перезагрузки сервера нет. Jmax — параметр клиентов, менялся на ходу: ходу нет, и вкладка отказывала."""
        self.d.takes = lambda p: int(p.get("Jmin", 0)) <= int(p.get("Jmax", 0))
        bad = {k: v for k, v in NEW.items() if k != "Jmax"}
        for own in (True, False):
            self.server(bad, own=own)
            self.assertEqual(self.has()[1], False)
            self.assertEqual(self.save(Jc="6"), "srv.jmin_jmax")            # и называет поле, а не «Protocol not supported»
            self.assertIs(self.save(Jmax="50")["restarted"], True)
            self.assertEqual(self.has(), (NEW, True))

    def test_running_server_is_not_restarted_for_nothing(self):
        t = self.server()
        self.assertIs(self.save(Jc="6", I1="<r 9>")["restarted"], False)    # на ходу: клиенты не отключаются
        self.assertEqual((len(self.d.starts), self.has()[0]["Jc"]), (1, "6"))
        self.assertIn(["awg", "syncconf", "awg0", t.sync_tmp], self.d.machine.nets[t.pid].seen)
        self.assertIs(self.save(S1="20")["restarted"], True)                # эти — только с перезапуском
        self.assertEqual(([p["S1"] for p in self.d.starts], self.has()[0]["S1"]), (["12", "20"], "20"))
        self.e.target.pid = self.d.get(NAME)["pid"]
        del self.d.machine.nets[self.e.target.pid].links["awg0"]
        self.m.update_server({"params": {"Jc": "6"}})                       # ничего не поменяли — и перезапускать незачем
        self.assertEqual(len(self.d.starts), 2)

    def test_switched_off_stays_off(self):
        """Выключенному — на диск, применит включение: «сервера нет» здесь не беда, запускать нечего."""
        self.server(running=False)
        self.e.target = system.awg_off_container(NAME)
        with mock.patch.object(self.e, "awg_on", lambda st: False, create=True):
            for v in ({"Jc": "6"}, {"S1": "20"}):
                self.assertIs(self.save(**v)["restarted"], False)
        self.assertEqual((self.d.starts, self.has()), ([], ({**NEW, "Jc": "6", "S1": "20"}, False)))

    def test_checked_with_what_is_saved(self):
        """Вкладка шлёт одно поле: Jmin больше сохранённого Jmax, S1 меньше 12 при сохранённом ключе — отказ до записи."""
        self.server()
        for params, said in (({"Jmin": "60"}, "srv.jmin_jmax"), ({"S1": "5"}, "srv.s_min"), ({"H2": "1"}, "srv.h_overlap"), ({"Jmax": ""}, "srv.jmin_jmax"), ({"S4": ""}, "srv.s_min")):
            self.assertEqual(self.save(**params), said, params)
        self.assertEqual((self.has()[0], len(self.d.starts)), (NEW, 1))
        self.assertIsInstance(self.save(Jmax="", Jmin=""), dict)
        self.assertEqual(self.has()[0], {k: v for k, v in NEW.items() if k not in ("Jmin", "Jmax")})     # стёртое — без пустой строки в файле

    def test_wrong_kinds_of_values(self):
        self.server()
        for body, said in (({"port": True}, "srv.bad_port"), ({"port": 1.5}, "srv.bad_port"), ({"params": "Jc"}, "err.bad_value"), ({"awg_on": "no"}, "err.bad_value")):
            with self.assertRaises(users.UserError) as cm:
                self.m.update_server(body)
            self.assertEqual(cm.exception.msg.key, said, body)


# ------------------------------------------------------- Я6а.10: «Сгенерировать новые» — только то, что этот AmneziaWG знает
class GenerateTest(MaskBase):
    def test_a_container_with_the_previous_amneziawg(self):
        """AmneziaWG 1.5 не знает ни S3, S4, ни ключа заголовков: с ними он не запускался, и VPN пропадал у всех."""
        self.d.takes = lambda p: set(p) <= set(OLD)
        self.server(OLD, own=False)
        new = self.m.regenerate_params()
        self.assertEqual(set(new), set(OLD))
        self.assertNotEqual(new["H1"], OLD["H1"])
        self.assertIs(self.save(**new)["restarted"], True)
        self.assertEqual(self.has(), (new, True))

    def test_a_newer_one_gets_all_it_has(self):
        for params, own in (({**OLD, "S3": "20", "S4": "8", "I1": "<r 9>"}, False), (NEW, False), (OLD, None)):
            self.server(params, own=own)
            new = self.m.regenerate_params()
            self.assertEqual(set(new), set(params))
            self.assertEqual(new.get("HeaderProtectionKey") == HPK, False)
            self.assertIsInstance(self.save(**new), dict)

    def test_switched_off(self):
        """Выключенный контейнер — те же правила: с этими настройками его потом включат."""
        for own, want in ((False, set(OLD)), (True, set(awgserver.generate_params()))):
            self.server(OLD, own=own, running=False)
            self.e.target = system.awg_off_container(NAME)
            self.assertEqual(set(self.m.regenerate_params()), want)

    def test_servers_of_the_panel_get_the_newest(self):
        self.server(OLD)
        self.assertEqual(set(self.m.regenerate_params()), set(awgserver.generate_params()))
        self.e.target = ya3a.Host(self.dir(), conf=text(OLD))
        with mock.patch.object(server_api, "engine", self.e):
            self.assertEqual(set(server_api.gen_server_params(None)["params"]), set(awgserver.generate_params()))

    def test_the_file_can_not_be_read(self):
        """Контейнер пропал, пока страница открыта: кнопке — ответ словами, а не внутренняя ошибка."""
        self.server(OLD, own=False)
        self.e.target.read_file = lambda p: None if p.endswith("start.sh") else (_ for _ in ()).throw(system.SysError("no such container"))
        with mock.patch.object(server_api, "engine", self.e), self.assertRaises(checks.HTTPError) as cm:
            server_api.gen_server_params(None)
        self.assertEqual((cm.exception.code, str(cm.exception.detail)), (400, "no such container"))


# ------------------------------------------------------------------- Я6а.11: подсказка под полем и «Сохранить» — об одном и том же
class CpsHintTest(unittest.TestCase):
    def test_the_same_answer(self):
        vals = ["", "<b 0xAA>", "<b 0xA>", "<b 0XAA>", "<B 0xAA>", "<r 10>", "<R 10>", "<Rc 5>", "<rd  7>", "<RD 7>", "<t>", "<T>", "<t 1>", "< r 3 >", "<r 0>", "<r 1401>", "<c>", "x", "<r 5> <t>", "<r 5><", "<>"]
        page = p4.node_page(f"return {json.dumps(vals)}.map(cpsSize);", p4.srv_view())
        mine = []
        for v in vals:
            try:
                mine.append(cps.size(v))
            except cps.CPSError:
                mine.append(None)
        self.assertEqual(dict(zip(vals, page)), dict(zip(vals, mine)))


# ---------------------------------------------------------------- Я6а.15: порт нового сервера — не из тех, что система раздаёт программам
class NewServerPortTest(unittest.TestCase):
    def test_the_form_leaves_it_to_the_panel(self):
        got = node_page.page("""
            SRV = { exists: false, can_init: true };
            const show = () => { $("#main").innerHTML = srvCreate(); bind.server(); return $("#i-port"); }, sent = () => LOG.filter((x) => x[0] === "POST").pop();
            const el = show(), was = [el.value, el.getAttribute("placeholder")];
            await press("#i-create"); const first = sent();
            show().value = "4433"; await press("#i-create"); return [was, first, sent()];""", s43.state(), tab="server", srv="return { exists: false, can_init: true };")
        self.assertEqual(got, [["", "авто: 1000–9999"], ["POST", "server/init", {"port": 0, "subnet": "10.8.1.0/24"}],
                               ["POST", "server/init", {"port": 4433, "subnet": "10.8.1.0/24"}]])

    def test_a_free_port(self):
        m, made = users.ServerManager(tr.eng()), []
        m.e.lock, m.e.trigger, m.e.target = mock.MagicMock(), mock.Mock(), ya3a.Host(tempfile.mkdtemp())
        m.e.store = Store(os.path.join(tempfile.mkdtemp(), "state.json"))
        m.e.target.exists = False
        with mock.patch.object(system, "init_host_server", lambda t, port, *a, **kw: made.append(port)), mock.patch.object(wginput, "udp_ports_in_use", lambda *a: set(range(1000, 9998))), \
                mock.patch.object(wginput, "own_net_clash", lambda *a, **kw: None), mock.patch.object(m, "_init_taken", lambda: ([9998], [])):
            server_api_engine = mock.Mock(srv=m)
            with mock.patch.object(server_api, "engine", server_api_engine):
                server_api.init_server(ya1.Req({"port": 0, "subnet": "10.8.1.0/24"}))
        self.assertEqual(made, [9999])


# --------------------------------------------------------------------------------- Я6а.18: «порт занят» — словами, а не строкой Docker
BUSY = ("Docker API POST /containers/awg-router-wg/start: HTTP 500 failed to set up container networking: driver failed programming external connectivity on "
        "endpoint awg-router-wg (…): " + "x" * 120 + ": failed to bind host port 0.0.0.0:2143/udp: address already in use")


class WhyDownTest(ya3a.Quiet):
    def test_words(self):
        for e, port, want in ((system.SysError(BUSY), 2143, "srv.port_busy port=2143"), (BUSY, 2143, "srv.port_busy port=2143"), (BUSY, 0, BUSY[:300]), (BUSY, None, BUSY[:300]),
                              ("driver failed: port is already allocated", 5, "srv.port_busy port=5"), (system.SysError(Msg("sys.wg_no_dir")), 5, "sys.wg_no_dir"), ("exit code 1", 5, "exit code 1")):
            got = system.why_down(e, port)
            self.assertEqual((str(got), isinstance(got, Msg)), (want, want[:4] in ("srv.", "sys.")))

    def said(self, e):
        return [(c[0][0], c[0][1].key, str(c[0][1].p["error"])) for c in e.event.call_args_list]

    def test_wireguard_in_a_container(self):
        d, e = self.dir(), tr.eng()
        self.file(d, "awgw0.conf", data=ya3a.CONF.replace("51820", "2143"))
        self.patch(config, "DRY_RUN", False)
        self.patch(wginput, "host_dir", lambda: d)
        self.patch(e, "_wg_clash", lambda *a: False)
        e.store = Store(os.path.join(self.dir(), "state.json"))
        t = tr.FakeRouter(tr.FakeSrv())
        why = [BUSY, BUSY, "no such image"]
        self.patch(wginput, "ensure", mock.Mock(side_effect=lambda *a, **kw: (_ for _ in ()).throw(system.SysError(why.pop(0)))))
        with mock.patch.object(system, "awg_place", lambda t: "10.9.0.0/24"):
            for _ in range(3):
                e._sync_wg_input(t, e.store.snapshot())
        self.assertEqual(self.said(e), [("error", "ev.wg_input_failed", "srv.port_busy port=2143"), ("error", "ev.wg_input_failed", "no such image")])      # одно и то же — один раз

    def test_amneziawg_switched_on(self):
        e = tr.eng()
        self.patch(config, "DRY_RUN", False)
        e.store = Store(os.path.join(self.dir(), "state.json"))
        d = self.dir()
        self.file(d, "awg0.conf", data=text(NEW, 2143))
        t = tr.FakeRouter(system.AwgOff(NAME, "awg0", CONF, "container", lambda p: f"{d}/{os.path.basename(p)}"))
        for why in (BUSY, BUSY, "no answer"):
            system.awg_switched[:] = [("on_failed", why)]
            e._sync_awg_switch(t, e.store.snapshot())
        self.assertEqual(self.said(e), [("error", "ev.awg_on_failed", "srv.port_busy port=2143"), ("error", "ev.awg_on_failed", "no answer")])
        os.unlink(os.path.join(d, "awg0.conf"))                 # файла нет — порт не назвать, а причина всё равно в событиях
        system.awg_switched[:] = [("on_failed", BUSY)]
        e._sync_awg_switch(t, e.store.snapshot())
        self.assertEqual(self.said(e)[-1], ("error", "ev.awg_on_failed", BUSY[:300]))


# ---------------------------------------------------------------- Я6б.15: устройство очереди пропало — интернет у клиентов остаётся
class Qos(t119.FakeTarget):
    """Ядро: перенаправление помнит само устройство, а не его имя. Устройства не стало — всё, что шлют клиенты, выбрасывается."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.ifb, self.to, self.bad = {}, {}, set()

    def gone(self, ifb):
        self.links.discard(ifb)
        self.qdiscs = [q for q in self.qdiscs if q["dev"] != ifb]
        self.ifb.pop(ifb)

    def ns(self, cmd, **kw):
        assert kw.get("check") is False, cmd                # отказ tc — не ошибка прохода: остальное в нём должно пройти
        had = {(q["dev"], q["kind"]) for q in self.qdiscs}
        r = super().ns(cmd, **kw)
        if cmd[:2] == ["tc", "-batch"]:
            name = os.path.basename(cmd[2])[3:-6]
            if name in self.bad:                            # половина встала, на остальном tc отказал
                r = subprocess.CompletedProcess(cmd, 1, "", f"refused {name}")
            elif (name.removesuffix("-in"), "ingress" if name.endswith("-in") else "htb") in had:
                raise AssertionError(f"{name}: File exists")
        if cmd[:3] == ["ip", "link", "add"] and not r.returncode:
            self.ifb[cmd[3]] = [False]                      # новое устройство — другое, хоть имя и прежнее; [поднято ли]
        elif cmd[:3] == ["ip", "link", "set"] and cmd[-1] == "up":
            self.ifb[cmd[3]][0] = True
        elif cmd[:2] == ["tc", "-batch"]:
            with open(cmd[2]) as f:
                lines = f.read()
            if " ingress" in lines:
                self.to[lines.split()[3]] = self.ifb[lines.split("dev ")[-1].split()[0]]
        elif cmd[:3] == ["tc", "qdisc", "del"] and cmd[-1] == "ingress":
            self.to.pop(cmd[4], None)
        return r

    def lost(self):
        """Интерфейсы, чьи клиенты сейчас без интернета."""
        return [dev for dev, i in self.to.items() if not any(i is x for x in self.ifb.values()) or not i[0]]


class LostIfbTest(unittest.TestCase):
    ST = {"settings": {"shaping": {"down": 100, "up": 50}}, "limits": {}, "upstreams": [{"id": "u1", "rate_down": 20, "rate_up": 5}]}

    def setUp(self):
        self.b = t119.SyncShapingTest("test_apply_keep_remove")
        self.e, self.t = self.b.engine(), Qos()
        self.e.rt = {"u1": mock.Mock(num=1, iface="awgr1", target_key="k1", kind="awg")}

    def go(self):
        self.t.calls.clear()
        self.b.run_sync(self.e, self.t, self.ST)

    def test_removed_by_somebody(self):
        """`rmmod ifb`: проход делал устройство заново, а перенаправление оставлял на прежнем — без интернета были все, шапка зелёная."""
        self.go()
        self.assertEqual((sorted(self.t.to), self.t.lost()), (["awg0", "awgr1"], []))
        for gone in (["awgq0"], ["awgq1"], ["awgq0", "awgq1"]):
            for x in gone:
                self.t.gone(x)
            self.assertEqual(len(self.t.lost()), len(gone))
            self.go()
            self.assertEqual((sorted(self.t.to), self.t.lost(), self.e.shape_state), (["awg0", "awgr1"], [], {"state": "on"}), gone)
            self.assertEqual({q["dev"] for q in self.t.qdiscs if q["kind"] == "htb"}, {"awg0", "awgq0", "awgr1", "awgq1"})
            self.go()
            self.assertEqual([c for c in self.t.calls if "-batch" in c], [])        # и больше ничего не трогается

    def test_can_not_be_made_again(self):
        """Модуля больше нет (ядро обновили, прежнее удалили): предела отдачи нет, и панель это говорит, а интернет есть."""
        self.go()
        self.t.gone("awgq0")
        self.t.gone("awgq1")
        self.t.fail.add("ifb")
        self.go()
        self.assertEqual((self.t.to, self.t.lost(), self.e.shape_state["error"].key, self.e.events), ({}, [], "sh.no_ifb", ["ev.shaping_failed"]))
        self.assertEqual(self.e.shape_state["error"].p, {"detail": "Error: Unknown device type."})
        self.t.fail.clear()
        self.e._shape_retry = 0.0
        self.go()
        self.assertEqual((sorted(self.t.to), self.t.lost(), self.e.shape_state), (["awg0", "awgr1"], [], {"state": "on"}))

    def devs(self):
        return {(q["dev"], q["kind"]) for q in self.t.qdiscs}

    def test_a_limit_is_taken_off(self):
        """Предел выхода сняли — его очередь, перенаправление и устройство убраны, у сервера ничего не тронуто."""
        srv = {("awg0", "htb"), ("awg0", "ingress"), ("awgq0", "htb")}
        up, down = {("awgr1", "htb")}, {("awgr1", "ingress"), ("awgq1", "htb")}
        full = self.ST
        for u, want in (({"rate_down": 20}, srv | down), ({"rate_up": 5}, srv | up), ({}, srv)):
            with self.subTest(u):
                self.ST = full
                self.setUp()
                self.go()
                self.assertEqual(self.devs(), srv | up | down)
                self.ST = {**full, "upstreams": [{"id": "u1", **u}]}
                self.go()
                self.assertEqual((self.devs(), "awgq1" in self.t.links, self.t.lost()), (want, down <= want, []))
                self.assertEqual([c for c in self.t.calls if "awg0" in c or "awgq0" in c], [["ip", "link", "set", "awgq0", "up"]])
                self.ST = full                                                   # вернули — снова всё на месте
                self.go()
                self.assertEqual((self.devs(), self.t.lost()), (srv | up | down, []))

    def test_a_limit_is_changed(self):
        self.go()
        self.ST = {**self.ST, "upstreams": [{"id": "u1", "rate_down": 30, "rate_up": 5}]}
        self.go()
        self.assertEqual([c[-2] for c in self.t.calls if "del" in c], ["awgq1"])           # заново — только это дерево
        self.assertEqual((sorted(self.t.to), self.t.lost(), self.e.shape_state), (["awg0", "awgr1"], [], {"state": "on"}))

    def test_somebody_took_the_queues_away(self):
        """Чужая `tc qdisc del`: чего в ядре нет, проход ставит снова — по факту, а не по памяти."""
        self.go()
        full = self.devs()
        for kind in ("htb", "ingress"):
            self.t.qdiscs = [q for q in self.t.qdiscs if q["kind"] != kind]
            self.go()
            self.assertEqual((self.devs(), self.t.lost()), (full, []), kind)

    def test_tc_refuses(self):
        for name, dev in (("awgq1", "awgq1"), ("awgr1-in", "awgr1")):
            with self.subTest(name):
                self.setUp()
                self.t.bad = {name}
                self.go()
                err = self.e.shape_state["error"]
                self.assertEqual((err.key, err.p), ("sh.failed", {"dev": dev, "detail": "refused " + name}))
                self.assertEqual(self.t.lost(), [])
                self.assertNotIn((dev, "ingress" if name.endswith("-in") else "htb"), self.devs())       # не оставлять половину
                self.t.bad, self.e._shape_retry = set(), 0.0
                self.go()
                self.assertEqual((sorted(self.t.to), self.e.shape_state), (["awg0", "awgr1"], {"state": "on"}))


# -------------------------------------------------------------------------- Я0.02: сервер выключили — скорости у его клиентов нет
class SpeedGoneTest(unittest.TestCase):
    def test_no_answer_no_speed(self):
        e, clock = tr.eng(), [1000.0]
        n = iter(range(1, 99))
        dump = mock.Mock(side_effect=lambda: {"A": {"rx": next(n) * 1000, "tx": 0}})
        e.target = mock.Mock(exists=True, key="k", dump=dump)
        e.target.server = e.target
        from app.engine import tunnels

        def ask(secs):
            clock[0] += secs
            r = e.client_speeds()
            for _ in range(200):
                if not e._cspeed["awg"]["busy"]:
                    return e.client_speeds() if secs else r
                tunnels.time.sleep(0.01)
        with mock.patch.object(tunnels.time, "time", lambda: clock[0]):
            ask(0)
            self.assertIn("A", ask(3))
            dump.side_effect = system.SysError("switched off")
            self.assertEqual(ask(3), {})
            self.assertEqual(ask(86400), {})
            dump.side_effect = lambda: {"A": {"rx": next(n) * 1000, "tx": 0}}
            ask(30)
            self.assertIn("A", ask(3))                      # включили — снова видно

    def test_what_is_counted(self):
        """Скорость — разница двух замеров одного сервера не старше CLIENT_SPEED_GAP; счётчик назад — клиента завели заново."""
        from app.engine import tunnels
        gap = tunnels.CLIENT_SPEED_GAP

        def two(first, second, secs=2.0, key="k", was=True):
            e = tr.eng()
            s = {"busy": True, "at": 0, "rates": {}, "prev": (1000.0, "k", {} if first is None else {"A": first}) if was else None}
            t = mock.Mock(key=key, dump=lambda: {"A": {"rx": second[0], "tx": second[1]}})
            t.server = t
            e._speed_sample(s, t, 1000.0 + secs)
            return s["rates"]
        self.assertEqual(two((1000, 5000), (3000, 5000)), {"A": [0, 1000]})             # только отдаёт
        self.assertEqual(two((1000, 5000), (1000, 9000)), {"A": [2000, 0]})             # только скачивает
        self.assertEqual(two((1000, 5000), (3000, 9000), gap), {"A": [round(4000 / gap), round(2000 / gap)]})
        for args, kw in ((((1000, 5000), (1000, 5000)), {}), (((1000, 5000), (500, 9000)), {}), (((1000, 5000), (3000, 100)), {}), ((None, (3000, 9000)), {}),
                         (((1000, 5000), (3000, 9000), gap + 1), {}), (((1000, 5000), (3000, 9000), 0), {}), (((1000, 5000), (3000, 9000)), {"key": "other"}),
                         (((1000, 5000), (3000, 9000)), {"was": False})):
            with self.subTest(args=args, kw=kw):
                self.assertEqual(two(*args, **kw), {})


# ------------------------------------------------------------------- Я6а.20 и соседи: чем сервер получает настройки (не ловил никто)
class ConfTest(unittest.TestCase):
    def test_what_the_running_server_gets(self):
        """`awg syncconf`: ключ, порт, маскировка, клиенты целиком, кроме отключённых. Строки awg-quick и I1–I5 он не берёт."""
        sc = awgserver.parse(f"""[Interface]
PrivateKey = {KEY}
Address = 10.8.1.0/24
ListenPort = 4242
DNS = 1.1.1.1
PostUp = iptables -A FORWARD -i awg0 -j ACCEPT
S1 = 12
# I1 = <r 9>
[Peer]
PublicKey = {ANNA}
PresharedKey = {HPK}
AllowedIPs = 10.8.1.2/32
Endpoint = 192.0.2.7:5555
PersistentKeepalive = 25
""")
        sc.peers += [awgserver.Peer(HPK, "", "10.8.1.3/32"), awgserver.Peer(KEY, "", "10.8.1.4/32", enabled=False)]
        self.assertEqual(sc.stripped(), f"[Interface]\nPrivateKey = {KEY}\nListenPort = 4242\nS1 = 12\n\n[Peer]\nPublicKey = {ANNA}\nPresharedKey = {HPK}\n"
                         f"AllowedIPs = 10.8.1.2/32\nEndpoint = 192.0.2.7:5555\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = {HPK}\nAllowedIPs = 10.8.1.3/32\n")

    def test_a_cleared_value_leaves_no_line(self):
        sc = awgserver.parse(text({**NEW, "I1": "<r 9>"}))
        self.assertIn("\n# I1 = <r 9>\n", sc.render())             # только подписью: сервер I1–I5 не берёт
        for k in ("S3", "I1", "I2"):
            sc.set(k, "")
            self.assertNotIn(k, sc.render())

    def test_only_client_values_wait_too(self):
        """Выключенному поменяли одни I1–I5 — это тоже ждёт включения."""
        a, b = awgserver.parse(text({**NEW, "I1": "<r 9>"})), awgserver.parse(text(NEW))
        self.assertFalse(a.same_interface(b))
        self.assertTrue(a.same_interface(awgserver.parse(a.render())))

    def test_quotes_in_a_command_of_a_person(self):
        self.assertEqual(awgserver._shell_parts("logger 'a; b' && iptables -A X; echo \"c && d\""), ["logger 'a; b'", "iptables -A X", "echo \"c && d\""])


if __name__ == "__main__":
    unittest.main()
