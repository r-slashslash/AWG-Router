"""1.27.0, этап 2.5, часть 3б: после новой установки протоколы выключены (владелец 2026-12-13 05:10).

Новая установка — AmneziaWG, WireGuard и SOCKS5 выключены, портов нет, пока их не включат на «Сервере»; обновление не меняет
ни одного выключателя; сервер, оставленный прошлой установкой с ключами и клиентами, не выключается — его клиенты работают.

1. Панель: первое состояние (нет state.json) берёт выключатели из data/new-install.json, который пишет установщик, — явно
   «выключен» (protos.DEFAULT_ON не меняется: это «записи нет», у обновившихся протоколы выключились бы), и убирает файл;
   запись выключателя AmneziaWG (data/awg-off.json) у первого состояния — тоже «выключен». Состояние есть — файл прежний,
   прочь, выключатели не трогаются.
2. Режим хоста: сервер AmneziaWG, который панель делает новым при выключенном выключателе, — его файлы: запись выключателя
   первой, служба не включается и не запускается; этот же проход видит его выключенным.
3. Установщик: новая установка — нет state.json; выключен только сервер, который он делает новым (новые ключи), — сохранённый
   конфиг, сервер на хосте, контейнер не панелью, ключи WireGuard прошлой установки работают; свой контейнер — как выключенный в
   панели (запись первой, политика «no», не запущен, страж закрыт); итог — без портов выключенных, одной строкой.
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import protos, store, system, users  # noqa: E402
from app.engine.server import ServerMixin  # noqa: E402
from test_v127_p5 import CONF, SH, Shell, block, sh_fn  # noqa: E402

KEY = "A" * 43 + "="


# ============================================================ 1. первое состояние панели
class FirstStateTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "state.json")
        self.seed = os.path.join(self.d, store.NEW_INSTALL)

    def put(self, name, value):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(value if isinstance(value, str) else json.dumps(value))

    def on(self, st):
        return {p: protos.is_on(st, p) for p in protos.PROTOS}

    def on_disk(self):
        with open(self.path) as f:
            return json.load(f)

    def test_new_install_everything_off(self):
        self.put(store.NEW_INSTALL, {"off": ["awg", "wg", "socks"]})
        s = store.Store(self.path)
        self.assertEqual(self.on(s.snapshot()), {"awg": False, "wg": False, "socks": False})
        st = self.on_disk()["settings"]
        # явно, а не «записи нет»: значение по умолчанию у AmneziaWG и WireGuard — «включён»
        self.assertIs(st["awg_on"], False)
        self.assertIs(st["wg"]["on"], False)
        self.assertIs(st["socks"]["on"], False)
        self.assertFalse(os.path.exists(self.seed), "файл новой установки берётся один раз")

    def test_engine_sees_them_off(self):
        self.put(store.NEW_INSTALL, {"off": ["awg", "wg", "socks"]})
        st = store.Store(self.path).snapshot()
        self.assertFalse(ServerMixin.awg_on(st))
        self.assertFalse(ServerMixin.wg_on(st))

    def test_kept_servers_stay_on(self):
        """Ключи AmneziaWG и WireGuard прошлой установки (или сервер, который установщик не делал новым): их нет в файле —
        выключатель как без записи, клиенты работают."""
        self.put(store.NEW_INSTALL, {"off": ["socks"]})
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": True, "wg": True, "socks": False})
        self.assertNotIn("awg_on", st["settings"])
        self.assertNotIn("on", st["settings"].get("wg") or {})

    def test_no_file_as_before(self):
        """Панель без установщика (демо, свой запуск compose): как до этой части — AmneziaWG и WireGuard включены."""
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": True, "wg": True, "socks": False})
        self.assertNotIn("awg_on", st["settings"])

    def test_switch_record_of_a_cut_install_keeps_awg_off(self):
        """Установка оборвалась после выключенного контейнера (запись выключателя есть), повтор нашёл его и «awg» в файл не
        написал: первое состояние — всё равно «выключен» (иначе панель включила бы его по записи)."""
        self.put(store.NEW_INSTALL, {"off": ["wg", "socks"]})
        self.put(store.AWG_OFF_NAME, {"mode": "container", "name": "amnezia-awg2", "own": True, "policy": "always"})
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": False, "wg": False, "socks": False})

    def test_switch_record_without_a_file(self):
        self.put(store.AWG_OFF_NAME, {"mode": "host", "unit": "awg-quick@awg0"})
        self.assertFalse(protos.is_on(store.Store(self.path).snapshot(), "awg"))

    def test_broken_record_does_not_count(self):
        self.put(store.AWG_OFF_NAME, "{not json")
        self.assertTrue(protos.is_on(store.Store(self.path).snapshot(), "awg"))
        self.put(store.AWG_OFF_NAME, {"mode": "other"})
        os.remove(self.path)
        self.assertTrue(protos.is_on(store.Store(self.path).snapshot(), "awg"))

    def test_broken_file_as_without_it(self):
        self.put(store.NEW_INSTALL, "{oops")
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": True, "wg": True, "socks": False})
        self.assertFalse(os.path.exists(self.seed))

    def test_unknown_names_ignored(self):
        self.put(store.NEW_INSTALL, {"off": ["vless", {"x": 1}, "wg"]})
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": True, "wg": False, "socks": False})
        self.assertNotIn("vless", st["settings"])

    def test_update_changes_no_switch(self):
        """Состояние уже есть (обновление, перезапуск): файл новой установки — прежний (оборвалось между записью состояния и
        его удалением, или его оставили руками) — прочь, выключатели те же до байта."""
        with open(self.path, "w") as f:
            json.dump({"settings": {"list_update_hours": 24}}, f)
        before = store.Store(self.path).snapshot()
        self.put(store.NEW_INSTALL, {"off": ["awg", "wg", "socks"]})
        self.put(store.AWG_OFF_NAME, {"mode": "container", "name": "amnezia-awg2", "own": True, "policy": "always"})
        st = store.Store(self.path).snapshot()
        self.assertEqual(self.on(st), {"awg": True, "wg": True, "socks": False})
        self.assertEqual(st["settings"], before["settings"])
        self.assertFalse(os.path.exists(self.seed))

    def test_second_start_keeps_them(self):
        self.put(store.NEW_INSTALL, {"off": ["awg", "wg", "socks"]})
        store.Store(self.path)
        st = store.Store(self.path).snapshot()          # второй запуск панели: файла нет, состояние — с выключателями
        self.assertEqual(self.on(st), {"awg": False, "wg": False, "socks": False})

    def test_written_before_the_file_goes(self):
        """Файл уходит только после записи состояния: оборвётся запись — следующий запуск прочтёт его снова."""
        self.put(store.NEW_INSTALL, {"off": ["awg", "wg", "socks"]})
        with mock.patch.object(store.Store, "_write", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                store.Store(self.path)
        self.assertTrue(os.path.exists(self.seed))
        self.assertFalse(protos.is_on(store.Store(self.path).snapshot(), "wg"))


# ============================================================ 2. режим хоста: новый сервер — выключенным
class FakeHost(system.HostTarget):
    def __init__(self, root, calls):
        self.root, self.calls = root, calls
        super().__init__("awg0")

    def host_path(self, p):
        return self.root + p

    def native(self, cmd, **kw):
        self.calls.append(("native", " ".join(cmd)))
        return subprocess.CompletedProcess(cmd, 0, "inactive\n", "")

    def write_file(self, p, text, mode=0o600):
        self.calls.append(("write", p))
        super().write_file(p, text, mode)


class HostInitTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.calls = []
        rec = os.path.join(self.d, "awg-off.json")
        save = system.awg_off_save

        def saving(r):
            self.calls.append(("record", r.get("mode")))
            save(r)
        for p in (mock.patch.object(system, "AWG_OFF", rec),
                  mock.patch.object(system, "awg_off_save", saving),
                  mock.patch.object(system, "genkey", lambda: (KEY, KEY)),
                  mock.patch.object(system, "install_host_runtime", lambda t: self.calls.append(("runtime", ""))),
                  mock.patch.object(system, "open_firewall_udp", lambda t, port: self.calls.append(("ufw", port)))):
            p.start()
            self.addCleanup(p.stop)
        self.t = FakeHost(self.d, self.calls)

    def kinds(self):
        return [k for k, _ in self.calls]

    def test_off_is_its_files(self):
        system.init_host_server(self.t, 4242, "10.8.1.0/24", {}, start=False)
        self.assertTrue(self.t.exists)
        self.assertTrue(os.path.exists(self.t.host_path(self.t.conf_path)))
        self.assertFalse([c for k, c in self.calls if k == "native" and "enable" in c], self.calls)
        self.assertFalse([c for k, c in self.calls if k == "native" and "start" in c], self.calls)
        rec = system.awg_off_load()
        self.assertEqual((rec.get("mode"), rec.get("unit")), ("host", "awg-quick@awg0"))

    def test_record_first(self):
        """Запись выключателя — раньше файлов сервера: оборвётся посередине — следующий проход сделает его снова, выключенным,
        а не включённым по «записи нет»."""
        system.init_host_server(self.t, 4242, "10.8.1.0/24", {}, start=False)
        self.assertLess(self.kinds().index("record"), self.kinds().index("write"), self.calls)
        self.assertLess(self.kinds().index("record"), self.kinds().index("runtime"), self.calls)

    def test_port_in_ufw_as_for_any_new_server(self):
        system.init_host_server(self.t, 4242, "10.8.1.0/24", {}, start=False)
        self.assertIn(("ufw", 4242), self.calls)

    def test_on_as_before(self):
        system.init_host_server(self.t, 4242, "10.8.1.0/24", {})
        self.assertIn(("native", "systemctl enable --now awg-quick@awg0"), self.calls)
        self.assertNotIn("record", self.kinds())
        self.assertEqual(system.awg_off_load(), {})

    def manager(self, awg_on):
        st = {"settings": {"awg_on": awg_on}}
        e = types.SimpleNamespace(lock=threading.RLock(), target=self.t, awg_on=ServerMixin.awg_on,
                                  store=types.SimpleNamespace(snapshot=lambda: st),
                                  event=mock.Mock(), trigger=mock.Mock())
        return users.ServerManager(e)

    def test_panel_follows_the_switch(self):
        """users.init_host (первый проход с AWG_INIT_PORT и кнопка «создать» — POST /api/server/init): выключатель
        «выключен» — сервер выключенным; этот же проход видит его так (не «интерфейс пропал» — тот поднял бы службу)."""
        m = self.manager(False)
        with mock.patch.object(system, "init_host_server") as init:
            m.init_host(4242, "10.8.1.0/24")
        self.assertIs(init.call_args.kwargs.get("start"), False)
        self.assertTrue(system.awg_is_off(self.t))
        self.assertEqual(system.server_of(self.t).base_kind, "host")

    def test_panel_on_as_before(self):
        m = self.manager(True)
        with mock.patch.object(system, "init_host_server") as init:
            m.init_host(4242, "10.8.1.0/24")
        self.assertIs(init.call_args.kwargs.get("start"), True)
        self.assertFalse(system.awg_is_off(self.t))


# ============================================================ 3. установщик
def between_once(start, end):
    a = SH.index(start)
    return SH[a:SH.index(end, a)]


# строка новой установки — по её комментарию (поломка самой строки не должна ронять модуль)
_c = SH.index("An update changes no switch\n") + len("An update changes no switch\n")
NEW_LINE = SH[_c:SH.index("\n", _c) + 1]
DECIDE = (sh_fn("awg_off_mode") + 'SRV_NAME=amnezia-awg2; MOVE_FROM=""; AWG_MODE=container; AMN=""\n'
          + between_once("AWG_OFF_NEW=0\n", "\nWG_HAD=0") + '\necho "OFF=$AWG_OFF_NEW"\n')


class NewInstallShellTest(Shell):
    def decide(self, new, how, conf=False, fresh=0, record=None):
        if conf:
            os.makedirs(self.srv, exist_ok=True)
            with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
                f.write(CONF)
        if record:
            with open(os.path.join(self.data, "awg-off.json"), "w") as f:
                json.dump(record, f)
        r, _ = self.run_sh(f'NEW_INSTALL={new}; INSTALL_AWG="{how}"; SRV_FRESH={fresh}; AWG_PORT=4242\n' + DECIDE)
        self.assertIn("OFF=", r.stdout, r.stdout + r.stderr)
        return r.stdout

    def test_new_install_is_only_where_the_panel_has_no_settings(self):
        r, _ = self.run_sh(NEW_LINE + 'echo "NEW=$NEW_INSTALL"\n')
        self.assertIn("NEW=1", r.stdout, r.stderr)
        with open(os.path.join(self.data, "state.json"), "w") as f:
            f.write("{}")
        r, _ = self.run_sh(NEW_LINE + 'echo "NEW=$NEW_INSTALL"\n')
        self.assertIn("NEW=0", r.stdout, r.stderr)

    def test_new_server_off(self):
        out = self.decide(1, "container")
        self.assertIn("OFF=1", out)
        self.assertIn("AmneziaWG will be installed into container amnezia-awg2, switched off", out)
        self.assertNotIn("4242", out)                       # без порта выключенного
        # режим хоста: сервер делает панель новым — выключенным, что бы ни лежало в папке своего контейнера
        self.assertIn("OFF=1", self.decide(1, "host", conf=True))

    def test_kept_config_stays_on(self):
        """Конфиг своего контейнера остался (те же ключи и клиенты): его клиенты работают — не выключать."""
        out = self.decide(1, "container", conf=True)
        self.assertIn("OFF=0", out)
        self.assertIn("UDP port 4242", out)

    def test_files_of_before_host_mode_are_set_aside_so_new(self):
        self.assertIn("OFF=1", self.decide(1, "container", conf=True, fresh=1))

    def test_cut_install_again_keeps_it_off(self):
        """Повтор оборванной установки: конфиг сделан, запись выключателя нового контейнера есть — снова выключенным."""
        out = self.decide(1, "container", conf=True,
                          record={"mode": "container", "name": "amnezia-awg2", "own": True, "policy": "always"})
        self.assertIn("OFF=1", out)

    def test_kept_or_moved_server_stays_on(self):
        """Сервер на хосте, контейнер не панелью, перенос — установщик сервер не делает: выключатель не трогается."""
        self.assertIn("OFF=0", self.decide(1, ""))

    def test_update_changes_nothing(self):
        """Обновление, у которого пропал свой контейнер (новый сервер): выключатель — как был у панели."""
        out = self.decide(0, "container")
        self.assertIn("OFF=0", out)
        self.assertIn("UDP port 4242", out)

    # ---------------------------------------------------- файл для первого состояния панели
    def seed(self, new, awg_new, wg_conf=False):
        if wg_conf:
            os.makedirs(self.wgd, exist_ok=True)
            with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
                f.write(CONF)
        r, _ = self.run_sh(f"NEW_INSTALL={new}; AWG_OFF_NEW={awg_new}\n" + sh_fn("new_install_off") + "new_install_off\n")
        p = os.path.join(self.data, "new-install.json")
        if not os.path.exists(p):
            return None, r
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        with open(p) as f:
            return json.load(f), r

    def test_seed_new_install(self):
        d, r = self.seed(1, 1)
        self.assertEqual(d, {"off": ["awg", "wg", "socks"]}, r.stderr)

    def test_seed_kept_wireguard_stays_on(self):
        d, _ = self.seed(1, 1, wg_conf=True)
        self.assertEqual(d, {"off": ["awg", "socks"]})

    def test_seed_kept_amneziawg_stays_on(self):
        d, _ = self.seed(1, 0)
        self.assertEqual(d, {"off": ["wg", "socks"]})

    def test_no_seed_on_an_update(self):
        d, _ = self.seed(0, 1)
        self.assertIsNone(d)

    def test_seed_is_what_the_panel_reads(self):
        """Тот же файл — первое состояние панели (store.Store): выключатели те, что решил установщик."""
        self.seed(1, 1)
        st = store.Store(os.path.join(self.data, "state.json")).snapshot()
        self.assertEqual({p: protos.is_on(st, p) for p in protos.PROTOS}, {"awg": False, "wg": False, "socks": False})

    def test_seed_before_any_container_or_panel_run(self):
        """Файл пишется до образов и контейнеров: любой модуль панели, который сделает первое состояние (compose run), уже
        его прочтёт."""
        self.assertLess(SH.index("\nnew_install_off\n"), SH.index("\npanel_image\n"))
        self.assertLess(SH.index("\nnew_install_off\n"), SH.index('if [ "$INSTALL_AWG" = container ]; then'))

    # ---------------------------------------------------- свой контейнер новой установки
    FUNCS = (sh_fn("run_server_container") + sh_fn("saved_port") + sh_fn("our_container") + sh_fn("dns_nets_of")
             + sh_fn("app_left") + sh_fn("router_up") + sh_fn("awg_off_to_container")
             + 'link_input_ip() { echo 10.255.255.243; }\n')

    def make(self, off):
        os.makedirs(self.srv, exist_ok=True)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write(CONF)
        body = (self.FUNCS + f'INSTALL_AWG=container; AWG_OFF_NEW={off}; IMAGE=awg-router:latest; AWG_PORT=51820\n'
                + block('if [ "$INSTALL_AWG" = container ]; then') + 'echo "POLICY=${SRV_POLICY:-} START=${SRV_START:-}"\n')
        r, ls = self.run_sh(body)
        self.assertNotIn("DIE", r.stdout, r.stdout + r.stderr)
        return r, ls, self.get_state().get("amnezia-awg2")

    def test_own_container_made_off(self):
        r, ls, c = self.make(1)
        self.assertEqual(c["status"], "created", ls)           # не запущен: порт ничего не слушает
        self.assertEqual(c["policy"], "no")                   # перезагрузка его не поднимет
        self.assertNotIn("docker start amnezia-awg2", ls)
        self.assertIn("AmneziaWG: container amnezia-awg2, switched off", r.stdout)
        self.assertNotIn("AmneziaWG is running", r.stdout)

    def test_own_container_off_record_as_the_panel_writes_it(self):
        """Запись — как у выключателя панели: свой, при включении — «always» (иначе после включения и перезагрузки VPN нет)."""
        self.make(1)
        with open(os.path.join(self.data, "awg-off.json")) as f:
            rec = json.load(f)
        self.assertEqual({k: rec.get(k) for k in ("mode", "name", "own", "policy")},
                         {"mode": "container", "name": "amnezia-awg2", "own": True, "policy": "always"})
        with mock.patch.object(system, "AWG_OFF", os.path.join(self.data, "awg-off.json")):
            self.assertEqual(system.awg_off_load()["policy"], "always")

    def test_own_container_off_guard_closed(self):
        """Запущенный руками, он не пускает клиентов никуда: файл стража — закрытый, как у выключенного панелью."""
        self.make(1)
        with open(os.path.join(self.srv, "awgr-guard-awg0.nft")) as f:
            self.assertEqual(f.read(), system.CLOSED_GUARD.format(iface="awg0"))

    def test_record_before_the_container(self):
        """Запись выключателя — раньше контейнера: оборвётся дальше — повтор и панель найдут его выключенным, а не
        «созданным, не запущенным» без записи (такой панель запустила бы сама)."""
        b = block('if [ "$INSTALL_AWG" = container ]; then')
        self.assertLess(b.index('awg_off_to_container "$SRV_NAME"'), b.index("run_server_container --guard"))

    def test_policy_and_start_back_for_later_containers(self):
        r, _, _ = self.make(1)
        self.assertIn("POLICY=always START=1", r.stdout)

    def test_on_as_before(self):
        r, ls, c = self.make(0)
        self.assertEqual((c["status"], c["policy"]), ("running", "always"), ls)
        self.assertFalse(os.path.exists(os.path.join(self.data, "awg-off.json")))
        self.assertIn("AmneziaWG is running", r.stdout)

    # ---------------------------------------------------- итог установщика
    # конец установщика как есть: функции итога и их вызовы по порядку
    SUMMARY = ('WG_WHERE="its own container awg-router-wg"; WG_HAD=0\n'
               + between_once("wg_port() {", "# ------------------------------------------------------------------ helper"))

    def summary(self, new, awg_new, wg_on):
        with open(os.path.join(self.data, "state.json"), "w") as f:
            json.dump({"settings": {"wg": {"on": wg_on}}}, f)
        if wg_on:
            os.makedirs(self.wgd, exist_ok=True)
            with open(os.path.join(self.wgd, "awgw0.conf"), "w") as f:
                f.write(CONF)
        r, _ = self.run_sh(f"NEW_INSTALL={new}; AWG_OFF_NEW={awg_new}\n" + self.SUMMARY)
        return r.stdout

    def test_summary_new_install(self):
        out = self.summary(1, 1, False)
        self.assertIn("OK Off, no ports open until switched on in the panel: AmneziaWG, WireGuard, SOCKS5", out)
        self.assertNotIn("WireGuard: switched off in the panel", out)       # одной строкой, не дважды
        self.assertNotIn("UDP port", out)

    def test_summary_kept_wireguard(self):
        out = self.summary(1, 0, True)
        self.assertIn("Off, no ports open until switched on in the panel: SOCKS5", out)
        self.assertIn("WireGuard (new): its own container awg-router-wg, UDP port 51820", out)

    def test_summary_update_as_before(self):
        out = self.summary(0, 0, False)
        self.assertNotIn("Off, no ports open", out)
        self.assertIn("WireGuard: switched off in the panel", out)


if __name__ == "__main__":
    unittest.main()
