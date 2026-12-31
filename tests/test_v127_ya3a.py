"""Исправления проверки Я, чат 3а — файл сервера: чтение и запуск (Я6а.02, 05, 06, 07, 09, 12, 13, 16, 17, Я8б.08, 16, Я13б.03, 19). Каждый
тест красный без своего исправления. Файлы — как их пишут руками, сторонние скрипты и старый «Блокнот»; команды — общая подделка."""
import contextlib
import glob
import io
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fakecmd  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_ya1 as ya1  # noqa: E402
from app import awgserver, config, kernelmod, leave, linkup, movehost, routernet, selfupdate, socksbox, store, system, uninstall, users, wginput  # noqa: E402
from app import engine as engine_mod  # noqa: E402
from app.engine import Engine, server  # noqa: E402

KEY, ANNA, BOB = ("A" * 42 + "E=", "B" * 42 + "E=", "C" * 42 + "E=")
CP1251 = "# сервер Васи\n".encode("cp1251")          # так подпись сохраняет старый «Блокнот»: не UTF-8
CONF = f"""[Interface]
PrivateKey = {KEY}
Address = 10.8.1.1/24
ListenPort = 51820

[Peer]
PublicKey = {ANNA}
AllowedIPs = 10.8.1.2/32
"""


class Quiet(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def patch(self, obj, name, new):
        p = mock.patch.object(obj, name, new)
        p.start()
        self.addCleanup(p.stop)
        return new

    def dir(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return d

    def file(self, *path, data):
        p = os.path.join(*path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        return p


def peers(sc):
    return [(p.public_key, p.ip, p.allowed_ips, p.enabled) for p in sc.peers]


# --------------------------------------------------------------------------- разбор: как файл читают сами awg и awg-quick
class ParseTest(unittest.TestCase):
    def test_notes_at_the_end_of_a_line(self):
        """awg и awg-quick отрезают всё за «#». С подписью порт читался нулём, и новым клиентам выдавали конфиг с портом 0 (Я6а.05)."""
        sc = awgserver.parse(f"[Interface] # наш\nPrivateKey = {KEY} # ключ\nAddress = 10.8.1.1/24 # дом\nListenPort = 51820 # main\n"
                             "PostUp = iptables -A FORWARD -i %i -j ACCEPT # пересылка\nJc = 4#\nMTU = # пусто\n# I1 = <b 0xff>\n"
                             f"[Peer] # Anna\nPublicKey = {ANNA} # Anna\nPresharedKey = {KEY}# psk\nAllowedIPs = 10.8.1.2/32 # телефон\n"
                             f"PersistentKeepalive = 25 # s\n[Peer]# Bob\nPublicKey={BOB}\nAllowedIPs=10.8.1.3/32\n")
        self.assertEqual((sc.port, str(sc.network), sc.get("PrivateKey"), sc.get("Jc"), sc.get("I1")),
                         (51820, "10.8.1.1/24", KEY, "4", "<b 0xff>"))
        self.assertEqual(sc.get("PostUp"), "iptables -A FORWARD -i %i -j ACCEPT")
        self.assertNotIn("MTU", dict(sc.iface))
        # «[Peer] # Anna» — начало клиента: раньше его строки ложились на предыдущего, и того не становилось
        self.assertEqual(peers(sc), [(ANNA, "10.8.1.2", "10.8.1.2/32", True), (BOB, "10.8.1.3", "10.8.1.3/32", True)])
        self.assertEqual((sc.peers[0].psk, sc.peers[0].extra), (KEY, [("PersistentKeepalive", "25")]))
        self.assertNotIn("#", sc.stripped())

    def test_a_client_switched_off_by_the_panel(self):
        sc = awgserver.parse(CONF + f"\n{awgserver.DISABLED_MARK}\n# [Peer] # Bob\n# PublicKey = {BOB} # Bob\n# AllowedIPs = 10.8.1.3/32\n"
                             "# AllowedIPs = 192.168.78.0/24 # дом\n")
        self.assertEqual(peers(sc)[1], (BOB, "10.8.1.3", "10.8.1.3/32, 192.168.78.0/24", False))
        self.assertEqual(peers(awgserver.parse(sc.render())), peers(sc))

    def test_hash_in_a_password_stays(self):
        """Файл пользователей SOCKS5 — того же вида, и «#» в пароле бывает: отрезанный, он закрыл бы человеку вход навсегда."""
        for off in (False, True):
            text = f"[Interface]\nAddress = 10.8.3.1/24\nListenPort = 1080\n\n[Peer]\nPublicKey = {ANNA}\nAllowedIPs = 10.8.3.2/32\nLogin = an#na\nPassword = ab#cd 12\n"
            sc = awgserver.parse(text)
            sc.peers[0].enabled = not off
            self.assertEqual(socksbox.login_of(awgserver.parse(sc.render()).peers[0]), ("an#na", "ab#cd 12"))

    def test_allowed_ips_on_several_lines(self):
        """awg складывает строки AllowedIPs. Панель брала последнюю: у роутера с домашней сетью адресом считалась сеть, его «Блокировать»
        и выход не действовали, а первая же правка любого клиента отключала ему VPN (Я6а.02)."""
        for lines, ip, all_ in (("AllowedIPs = 10.8.1.7/32\nAllowedIPs = 192.168.78.0/24", "10.8.1.7", "10.8.1.7/32, 192.168.78.0/24"),
                                ("AllowedIPs = fd66:1::7/128\nAllowedIPs = 10.8.1.7/32", "10.8.1.7", "fd66:1::7/128, 10.8.1.7/32"),
                                ("AllowedIPs = 10.8.1.7/32\nAllowedIPs =", "10.8.1.7", "10.8.1.7/32"),
                                ("AllowedIPs =\nAllowedIPs = 10.8.1.7/32", "10.8.1.7", "10.8.1.7/32")):
            sc = awgserver.parse(CONF + f"\n[Peer]\nPublicKey = {BOB}\n{lines}\n")
            self.assertEqual(peers(sc)[1], (BOB, ip, all_, True), lines)
            self.assertEqual(peers(awgserver.parse(sc.stripped()))[1], (BOB, ip, all_, True))       # и сервер не забывает его адреса
        self.assertEqual(sc.next_ip(), "10.8.1.3")

    def test_addresses_on_several_lines(self):
        """awg-quick складывает и строки Address. IPv6 первой — подсети панель не видела: клиента не добавить, а в контейнере VPN нет ни у
        кого (Я6а.07)."""
        two = CONF.replace("Address = 10.8.1.1/24", "Address = fd66:1::1/64\nAddress = 10.8.1.1/24")
        for text in (two, two.replace("Address = fd66:1::1/64\n", "Address = fd66:1::1/64, fd66:2::1/64 # v6\n")):
            sc = awgserver.parse(text)
            self.assertEqual((str(sc.network), sc.next_ip(), users.panel_dns_addr(sc), awgserver.network_of(text)),
                             ("10.8.1.1/24", "10.8.1.3", "10.8.1.1", "10.8.1.0/24"))
        self.assertIsNone(users.panel_dns_addr(awgserver.ServerConf()))

    def test_new_subnet_takes_the_place_of_the_old_one(self):
        for was, now in ((["fd66:1::1/64", "10.8.1.1/24"], ["10.77.0.1/24, fd66:1::1/64"]), (["10.8.1.1/24", "10.9.1.1/24"], ["10.77.0.1/24"]),
                         (["10.8.1.1/24, fd66:1::1/64"], ["10.77.0.1/24, fd66:1::1/64"]), (["10.8.1.1/24"], ["10.77.0.1/24"]), ([], ["10.77.0.1/24"])):
            sc = awgserver.ServerConf(iface=[("PrivateKey", KEY), *(("Address", x) for x in was), ("ListenPort", "5")])
            sc.set_network("10.77.0.1/24")
            self.assertEqual([v for k, v in sc.iface if k == "Address"], now)
            self.assertEqual([k for k, _ in sc.iface], ["PrivateKey", "Address", "ListenPort"] if was else ["PrivateKey", "ListenPort", "Address"])

    def test_the_field_subnet(self):
        """«Сервер» → «Подсеть» у файла, где IPv6 первой строкой: с двумя подсетями сервер не остаётся, IPv6 человека — тоже на месте."""
        e = Engine(store.Store(os.path.join(tempfile.mkdtemp(), "state.json")))
        self.addCleanup(shutil.rmtree, os.path.dirname(e.store.path))
        with mock.patch.dict(os.environ), mock.patch.object(config, "DRY_RUN", True):
            e.target = t = system.DemoTarget()
            was = t.read_file(t.conf_path)
            self.addCleanup(t.write_file, t.conf_path, was)
            t.write_file(t.conf_path, CONF.split("[Peer]")[0].replace("Address = ", "Address = fd66:1::1/64\nAddress = "))
            e.srv.update_server({"address": "10.77.0.0/24"})
            sc = awgserver.parse(t.read_file(t.conf_path))
        self.assertEqual([v for k, v in sc.iface if k == "Address"], ["10.77.0.1/24, fd66:1::1/64"])

    def test_nat_of_every_line_follows_the_subnet(self):
        """Руководства пишут каждую команду своей строкой, и NAT — не в первой: сменили подсеть — сайты «Напрямую» не открывались (Я6а.09)."""
        nat = "iptables -t nat -{} POSTROUTING -s {} -o eth0 -j MASQUERADE"
        sc = awgserver.ServerConf(iface=[("PostUp", "sysctl -w net.ipv4.ip_forward=1"), ("PostUp", "iptables -A FORWARD -i %i -j ACCEPT"),
                                         ("PostUp", nat.format("A", "10.8.1.0/24")), ("PostDown", "true"), ("PostDown", nat.format("D", "10.8.1.0/24")),
                                         ("FwMark", "-s 10.8.1.0/24 ")])
        was = list(sc.iface)
        self.assertFalse(awgserver.retarget_nat(sc, "10.9.9.0/24", "10.77.0.0/24"))
        self.assertEqual(sc.iface, was)
        self.assertTrue(awgserver.retarget_nat(sc, "10.8.1.0/24", "10.77.0.0/24"))
        self.assertEqual(sc.iface, [*was[:2], ("PostUp", nat.format("A", "10.77.0.0/24")), was[3], ("PostDown", nat.format("D", "10.77.0.0/24")), was[5]])

    def test_scripts_read_it_the_same_way(self):
        """Подсеть, которую берёт start.sh без стража, и порт, с которым установщик делает контейнер заново."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)

        def sh(code, text):
            with open(os.path.join(d, "awg0.conf"), "w") as f:
                f.write(text)
            return subprocess.run(["bash", "-c", code], capture_output=True, text=True, env={**os.environ, "CONF": f"{d}/awg0.conf", "SRV_DATA": d}).stdout.strip()
        with open(os.path.join(ROOT, "awg-server", "start.sh")) as f:
            start = f.read()
        with mock.patch.object(config, "DRY_RUN", False):                    # панель узнаёт свой start.sh по строке в нём: не узнает — подсеть не сменить
            for text, own in ((start, True), ("iptables -A FORWARD -s 10.8.1.0/24 -j ACCEPT", False)):
                t = types.SimpleNamespace(kind="container", read_file=lambda p, text=text: text)
                self.assertIs(users.ServerManager.subnet_follows_conf(t), own)
        net = start.split("# подсеть клиентов —", 1)[1].split("SUBNET=$(awk", 1)[1].split("SUBNET=${SUBNET:-", 1)[0]
        net = "SUBNET=$(awk" + net + 'echo "$SUBNET"'
        for addr, want in (("Address = 10.8.1.0/24", "10.8.1.0/24"), ("Address = 10.8.1.1/24 # дом", "10.8.1.1/24"), ("Address=10.8.1.1/24#дом", "10.8.1.1/24"), ("Address = 10.8.1.1/24, fd66:1::1/64", "10.8.1.1/24"),
                           ("Address = fd66:1::1/64\nAddress = 10.8.1.1/24", "10.8.1.1/24"), ("Address = fd66:1::1/64,10.8.1.1/24", "10.8.1.1/24"),
                           ("# Address = 10.9.9.1/24\nAddress = 10.8.1.1/24", "10.8.1.1/24"), ("PostUp = echo Address = 10.9.9.1/24", "")):
            self.assertEqual(sh(net, f"[Interface]\n{addr}\nListenPort = 5\n"), want, addr)
        with open(os.path.join(ROOT, "install.sh")) as f:
            port = next(x for x in f.read().split("\n") if x.startswith("  sed -n") and "$SRV_DATA/awg0.conf" in x)
        for line, want in (("ListenPort = 51820", "51820"), ("ListenPort = 51820 # main", "51820"), ("ListenPort=51820#main", "51820"), ("ListenPort = 51820x", ""),
                           ("# ListenPort = 51820", "")):
            self.assertEqual(sh(port, f"[Interface]\n{line}\n"), want, line)


    def test_a_file_with_no_place_for_a_client(self):
        sc = awgserver.parse(CONF.replace("10.8.1.1/24", "10.8.1.1/30") + f"\n[Peer]\nPublicKey = {BOB}\nAllowedIPs = 10.8.1.3/32\n")
        with self.assertRaises(awgserver.ServerConfError) as cm:
            sc.next_ip()
        self.assertEqual(cm.exception.msg.key, "srv.subnet_full")

    def test_the_whole_file(self):
        """Что пишется в файл и что получает работающий сервер — целиком: потерянная строка здесь — VPN ни у кого."""
        sc = awgserver.parse(CONF)
        for k, v in (("Jc", "4"), ("H1", "7"), ("I1", "<b 0xff>"), ("MTU", "1400"), ("S3", "9")):
            sc.set(k, v)
        sc.set("H1", "8")
        for k in ("S3", "S4", "I2"):
            sc.set(k, "")                                       # стёрли значение — строки нет, а не «S3 = »
        sc.peers[0].psk = KEY
        sc.peers[0].extra = [("Endpoint", "203.0.113.5:1"), ("PersistentKeepalive", "25"), ("MTU", "1")]
        sc.peers += [awgserver.Peer(BOB, "", "10.8.1.3/32", enabled=False), awgserver.Peer(KEY, "", "10.8.1.4/32")]
        self.assertEqual(sc.render(), f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.1.1/24\nListenPort = 51820\nJc = 4\nH1 = 8\nMTU = 1400\n# I1 = <b 0xff>\n\n"
                         f"{awgserver.DISABLED_MARK}\n# [Peer]\n# PublicKey = {BOB}\n# AllowedIPs = 10.8.1.3/32\n{awgserver.DISABLED_END}\n\n"
                         f"[Peer]\nPublicKey = {ANNA}\nPresharedKey = {KEY}\nAllowedIPs = 10.8.1.2/32\nEndpoint = 203.0.113.5:1\nPersistentKeepalive = 25\nMTU = 1\n{awgserver.LAST_MARK} AllowedIPs = 10.8.1.3/32\n\n"
                         f"[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.8.1.4/32\n")
        self.assertEqual(sc.stripped(), f"[Interface]\nPrivateKey = {KEY}\nListenPort = 51820\nJc = 4\nH1 = 8\n\n"
                         f"[Peer]\nPublicKey = {ANNA}\nPresharedKey = {KEY}\nAllowedIPs = 10.8.1.2/32\nEndpoint = 203.0.113.5:1\nPersistentKeepalive = 25\n\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.8.1.4/32\n")
        other = awgserver.parse(sc.render())
        self.assertTrue(sc.same_interface(other))
        sc.set("I1", "")
        self.assertNotIn("I1", sc.render())
        self.assertFalse(sc.same_interface(other))              # и правка одних I1–I5 — правка
        self.assertEqual(sc.with_interface(other).get("I1"), "<b 0xff>")


# ------------------------------------------------------------------------------------------------ Я6а.13: подписи в файле
class NotesTest(Quiet):
    def test_what_is_lost(self):
        for add in ("### Client Anna", "#[Peer]\n#PublicKey = x", "; Anna", "# begin Boris #", "Table = off # не трогать", f"{awgserver.DISABLED_MARK}\n# [Peer]\n# PublicKey = {BOB} # Bob",
                    f"{awgserver.DISABLED_MARK}\n# [Peer]\n# PublicKey = {BOB}\n\n# Anna = 1"):
            self.assertTrue(awgserver.has_notes(CONF + "\n" + add + "\n"), add)
        for add in ("", "#", "##########", "\r", "# I1 = <b 0xff>\n# I2 = \n#I3 = <t>"):
            self.assertFalse(awgserver.has_notes(CONF + "\n" + add + "\n"), add)
        self.assertFalse(awgserver.has_notes(None))

    def test_the_panel_leaves_none(self):
        """Свои файлы копий не плодят: ни отключённый клиент, ни I1–I5, ни пароль с решёткой."""
        sc = awgserver.new_server(KEY, 5, "10.8.1.0/24", awgserver.generate_params(True))
        self.assertTrue(sc.get("I1"))
        for on in (True, False):
            p = awgserver.Peer(ANNA, KEY, "10.8.1.2/32", enabled=on)
            p.extra = [("Login", "anna"), ("Password", "ab#cd1234")]
            sc.peers.append(p)
        self.assertFalse(awgserver.has_notes(sc.render()))
        self.assertFalse(awgserver.has_notes(awgserver.parse(sc.render()).render()))

    def srv(self, conf):
        """Настоящий ServerManager._write на файлах сервера хоста."""
        root = self.dir()
        self.t = t = Host(root, conf)
        self.said = []
        eng = types.SimpleNamespace(event=lambda k, m: self.said.append((k, m)), target=t, trigger=lambda: None, clients=[], lock=contextlib.nullcontext())
        return users.ServerManager(eng), t

    def copies(self):
        return sorted(glob.glob(self.t.host_path(self.t.conf_path) + ".*"))

    def test_a_copy_before_the_first_rewrite(self):
        """Сервер поставлен не панелью, и кто есть кто записано подписями: первая же запись панели стирала их без следа. Копия — байт в байт
        (подписи бывают и не в UTF-8), только для root: в файле ключи."""
        text = CONF.encode() + b"\n" + "### Client Боб\n".encode("cp1251") + f"[Peer]\nPublicKey = {BOB}\nAllowedIPs = 10.8.1.3/32\n".encode()
        srv, t = self.srv(text)
        for n in range(2):                                      # вторая запись — уже своего файла
            sc, rows = srv.load(t)
            srv._write(t, sc, rows)
            one, = self.copies()
            self.assertEqual([(k, m.key, m.p["file"]) for k, m in self.said], [("warn", "ev.conf_notes_kept", one[len(t.root):])], n)
        with open(one, "rb") as f:
            self.assertEqual(f.read(), text)
        self.assertEqual(os.stat(one).st_mode & 0o777, 0o600)
        self.assertRegex(one, r"/awg0\.conf\.before-\d{8}-\d{6}$")
        self.assertEqual([p.public_key for p in srv.load(t)[0].peers], [ANNA, BOB])

    def test_no_copy_of_its_own_file(self):
        srv, t = self.srv(CONF)
        sc, rows = srv.load(t)
        srv._write(t, sc, rows)
        self.assertEqual((self.copies(), self.said), ([], []))

    def test_no_room_for_the_copy(self):
        """Копия не записалась — файл человека прежний."""
        srv, t = self.srv(CONF + "\n### Client Anna\n")
        sc, rows = srv.load(t)
        self.patch(system.Target, "keep_copy", mock.Mock(side_effect=OSError(28, "No space left on device")))
        with self.assertRaises(OSError):
            srv._write(t, sc, rows)
        self.assertIn("### Client Anna", t.read_file(t.conf_path))

    def test_switched_off_container(self):
        """Выключенный сервер: своя папка — на диске хоста, чужой контейнер — через Docker (текстом)."""
        root = self.dir()
        self.file(root, "awg0.conf", data=CP1251 + CONF.encode())
        t = system.AwgOff("amnezia-awg2", "awg0", "/opt/amnezia/awg/awg0.conf", "container", lambda p: root + "/" + os.path.basename(p))
        with open(root + "/" + os.path.basename(t.keep_copy(t.conf_path)), "rb") as f:
            self.assertEqual(f.read(), CP1251 + CONF.encode())
        d = fakecmd.Docker()
        self.patch(system, "_UnixHTTP", d.conn)
        c = d.add("amnezia-awg2", running=False, files={"/opt/amnezia/awg/awg0.conf": "# Anna\n" + CONF})
        t = system.AwgOff("amnezia-awg2", "awg0", "/opt/amnezia/awg/awg0.conf", "container")
        self.assertEqual(c["files"][t.keep_copy(t.conf_path)], "# Anna\n" + CONF)

    def test_removing_everything_takes_the_copies(self):
        """В копиях ключи: «убрать всё» не должно оставить их на сервере."""
        d = self.dir()
        for n in ("awg0.conf", "awg0.conf.before-20261231-101010", "clientsTable.broken-20261231-101010", "wg7.conf"):
            self.file(d, n, data=CONF)
        with open(os.path.join(ROOT, "install.sh")) as f:
            text = f.read()
        fn = "host_server_files() {" + text.split("\nhost_server_files() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        out = subprocess.run(["bash", "-uc", fn + "host_server_files"], capture_output=True, text=True, env={**os.environ, "HOSTCONF": d + "/awg0.conf"})
        self.assertEqual(sorted(os.path.basename(x) for x in out.stdout.split()), ["awg0.conf", "awg0.conf.before-20261231-101010", "clientsTable.broken-20261231-101010"], out.stderr)


class Host(system.HostTarget):
    """Сервер на хосте: файлы — в своей папке, команды — общая подделка."""

    def __init__(self, root, conf=CONF, port=51820, up=True):
        self.root = root
        super().__init__("awg0")
        self.net = fakecmd.Net({"awg0": ["10.8.1.1/24"]} if up else {})
        self.net.ports["awg0"] = port
        self.restarts, self.after = 0, None
        os.makedirs(os.path.dirname(self.host_path(self.conf_path)), exist_ok=True)
        with open(self.host_path(self.conf_path), "wb") as f:
            f.write(conf if isinstance(conf, bytes) else conf.encode())
        self.exists = True

    def host_path(self, p):
        return self.root + p

    def native(self, cmd, **kw):
        if cmd[:2] == ["systemctl", "enable"] or cmd[1] == "syncconf":
            return fakecmd.answer(cmd)
        return self.net(cmd, **kw)

    ns = native

    def restart(self):
        self.restarts += 1
        if self.after:
            self.after()


# ------------------------------------------------------------------------------- Я6а.12, Я8б.16, Я8б.08: байт не в UTF-8
class ReadTest(Quiet):
    """Подпись в чужой кодировке awg пропускает — и панель тоже, где бы она ни читала файл сервера."""

    def test_every_reader(self):
        d = self.dir()
        self.patch(config, "HOST_ROOT", d)
        for name in (config.WG_IFACE + ".conf", socksbox.CONF_NAME):
            self.file(d, "opt", name, data=CP1251 + CONF.encode())
        net = "10.8.1.0/24"
        self.assertEqual((wginput.subnet("/opt"), socksbox.subnet("/opt")), (net, net))
        self.assertIn("ListenPort", wginput.conf_text("/opt"))
        wginput.set_server("/opt", port=1234)
        two = self.file(d, "two", config.WG_IFACE + ".conf", data=CONF.replace("Address = ", "Address = fd66:1::1/64\nAddress = "))
        wginput.set_server("/two", net="10.77.0.0/24")
        with open(two) as f:
            self.assertIn("\nAddress = 10.77.0.1/24, fd66:1::1/64\nListenPort", f.read())        # прежней подсети не осталось
        socksbox.set_server("/opt", port=1235)
        self.assertEqual((wginput.read_conf("/opt").port, socksbox.read_conf("/opt").port), (1234, 1235))
        p = self.file(d, "x.conf", data=CP1251 + CONF.encode())
        self.assertEqual(linkup._subnet(uninstall._read(p)), net)
        t = Host(self.dir(), CP1251 + CONF.encode())
        self.assertEqual((t.own_port(), awgserver.parse(t.read_file(t.conf_path)).port), (True, 51820))
        self.assertIsNone(t.read_file("/нет"))

    def test_the_link_before_the_container(self):
        """Обновление ставит стража до запуска контейнера: с байтом вместо подсети была ошибка Python, а страж — закрытый."""
        d = self.dir()
        self.file(d, "awg0.conf", data=CP1251 + CONF.encode())
        lay = {"driver": "macvlan", "subnet": "172.30.0.0/28", "awg": "172.30.0.3", "router": "172.30.0.2"}
        self.patch(routernet, "ensure_link", lambda busy=(): lay)
        self.patch(routernet, "ensure_router", lambda lay: None)
        self.patch(system, "_wg_subnet", lambda: None)
        done = self.patch(linkup, "write_guard", mock.Mock())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(linkup.link_up(["--guard-dir", d]), 0)
        self.assertEqual(done.call_args.args[:2], (d, "10.8.1.0/24"))

    def test_the_folder_set_aside(self):
        d = self.dir()
        self.patch(system.HostTarget, "host_path", lambda self, p: d + p)
        self.file(d + config.HOST_AWG_DIR.rstrip("/") + ".moved-20261231-101010", "awg0.conf", data=CP1251 + CONF.encode())
        self.assertEqual(leave._aside_net(system.HostTarget("awg0")), "10.8.1.0/24")

    def test_move(self):
        """Перенос между хостом и контейнером отказывал словами Python (Я8б.08)."""
        d, out = self.dir(), self.dir()
        self.file(d, "awg0.conf", data=CP1251 + CONF.encode())
        self.file(d, "clientsTable", data='[{"clientId": "%s", "userData": {"clientName": "Вася"}}]'.encode("cp1251") % ANNA.encode())
        self.file(d, "wireguard_psk.key", data=KEY.encode() + b"\xcf\n")
        say = io.StringIO()
        with contextlib.redirect_stdout(say), contextlib.redirect_stderr(say), mock.patch.object(movehost, "say_own_hooks"):
            self.assertEqual((movehost.main(["check", d, "own"]), movehost.main(["own", d, out])), (0, 0), say.getvalue())
        self.assertEqual(sorted(os.listdir(out)), ["awg0.conf", "clientsTable", "wireguard_psk.key"])
        self.assertIn("port=51820 clients=1", say.getvalue())

    def test_which_file_moves_and_which_does_not(self):
        d = self.dir()
        self.file(d, "a.conf", data=CONF.replace("51820", "1111"))
        self.file(d, "awg0.conf", data=CONF)
        self.assertEqual(movehost.read_source(d)[0].port, 51820)
        for a, b in ((f"PrivateKey = {KEY}\n", ""), ("Address = 10.8.1.1/24\n", ""), ("Address = 10.8.1.1/24", "Address = fd66:1::1/64"), ("51820", "0"), ("51820", "70000"), ("51820", "порт")):
            self.file(d, "awg0.conf", data=CONF.replace(a, b))
            with self.assertRaises(movehost.MoveError, msg=(a, b)):
                movehost.read_source(d)
        with mock.patch.object(movehost, "undo") as undo, mock.patch.object(sys, "argv", ["movehost", "undo"]):
            self.assertEqual(movehost.main(), 0)
        undo.assert_called_once_with()

    def test_not_read_is_not_empty(self):
        """Docker промолчал, пока читали выключенный сервер: «не прочиталось», а не «клиентов нет»."""
        srv = users.ServerManager(types.SimpleNamespace())
        t = types.SimpleNamespace(conf_path="/c", clients_table_path="/t", read_file=lambda p: None)
        off = system.AwgOff("x", "awg0", "/c", "container", lambda p: "/нет/такого", missing=True)
        self.assertEqual(srv.load(off)[1], [])
        off.missing = False
        for x in (t, off):
            with self.assertRaises(users.UserError) as cm:
                srv.load(x)
            self.assertEqual(cm.exception.msg.key, "srv.no_server")

    def test_a_command_that_never_answers_is_a_reason(self):
        slow = subprocess.TimeoutExpired(["systemctl", "restart", "x"], 60)
        for e in (slow, ValueError("bad value")):
            err = io.StringIO()
            with mock.patch.object(movehost, "check", side_effect=e), contextlib.redirect_stderr(err):
                self.assertEqual(movehost.main(["check", "/x"]), 1)
            self.assertIn(str(e), err.getvalue())
        out = io.StringIO()
        with mock.patch.object(wginput, "host_present", return_value=True), mock.patch.object(wginput, "remove_host", side_effect=slow), contextlib.redirect_stdout(out), \
                mock.patch.object(leave.signal, "signal"):
            self.assertEqual(leave.main([]), 1)
        self.assertIn("systemctl restart x: no answer in 60 s. Nothing was rolled back", out.getvalue())


# ------------------------------------------------------------------------ Я6а.12: панель запустилась и клиентов не прочитала
class NeverListedTest(ya1.PassTest):
    """Проход, который не прочитал клиентов с самого запуска панели: прежде правила вставали без личных настроек, и клиент с «Блокировать» шёл
    с адреса сервера. Шапка при этом была зелёной."""

    def setUp(self):
        super().setUp()
        self.broken = OSError(5, "Input/output error")
        self.patch(self.e.srv, "list_clients", self.step("list_clients", lambda t, names=True: self.read()))

    def read(self):
        if self.broken:
            raise self.broken
        return [{"public_key": ANNA, "ip": "10.8.1.2"}]

    def test_rules_stay_until_the_clients_are_read(self):
        for t in (tr.FakeRouter(tr.FakeSrv()), ya1.FakeHost()):
            with self.subTest(t.kind):
                self.setUp()
                e, mode = self.e, "router" if t.kind == "router" else "host"
                t.net.tables["ip " + config.NFT_TABLE] = before = "\tchain c_prerouting {\n\t\t" + ya1.nftgen.HOLD_MARK + "\n\t}\n"
                self.patch(system.server_of(t), "gone", lambda: False)
                first = self.go(t)
                self.assertEqual(first[-2:], ["list_clients", "list_clients"])              # с именами и без — и дальше ничего
                for _ in range(2):                                                          # и вторым, и третьим проходом: «новая цель» уже не новая
                    self.assertEqual(self.go()[-2:], ["list_clients", "list_clients"])
                self.assertEqual(t.net.tables["ip " + config.NFT_TABLE], before)
                self.assertFalse([s for s in t.net.seen if "nft" in s and "-f" in s])
                self.assertEqual((e.target_error.key, "Input/output error" in str(e.target_error), e.last_reconcile), ("ev.clients_failed", True, None))
                self.assertEqual(self.said(), ["ev.clients_failed"])                        # одна строка, а не каждые 10 с
                self.broken = None
                want = [x for x in expected_after(mode) if x not in ("_stop_all", "_stop_sni", "_stop_dns", "_sysctl")]
                self.assertEqual(self.go(), want)                                           # правила «до туннелей» — тоже
                self.assertEqual((e.target_error, e.clients[0]["ip"]), (None, "10.8.1.2"))
                self.assertEqual(self.go(), ya1.expected(mode))

    def test_read_once_and_then_not(self):
        """Работающая панель держит прежний список и идёт дальше: сроки, выходы и правила — о нём."""
        t = tr.FakeRouter(tr.FakeSrv())
        self.patch(system.server_of(t), "gone", lambda: False)
        self.broken = None
        self.go(t)
        self.broken = OSError(5, "Input/output error")
        for _ in range(3):
            self.assertIn("build_ruleset", self.go())
        self.assertEqual((self.e.clients[0]["ip"], self.e.target_error), ("10.8.1.2", None))
        self.assertEqual(self.said().count("ev.clients_failed"), 1)
        self.broken = OSError(5, "another reason")
        self.go()
        self.assertEqual(self.said().count("ev.clients_failed"), 2)
        self.broken = None
        self.go()
        self.broken = OSError(5, "another reason")                                          # прошло и вернулось — сказать снова
        self.go()
        self.assertEqual(self.said().count("ev.clients_failed"), 3)

    def test_the_server_is_only_restarting(self):
        """Вход перезапускается, пока панель запускается: ждать молча, но и без правил с пустым списком."""
        t = tr.FakeRouter(tr.FakeSrv())
        self.patch(system.server_of(t), "gone", lambda: True)
        self.assertEqual(self.go(t)[-1], "list_clients")
        self.assertEqual((self.said(), self.e.target_error, self.e._unread), ([], None, True))

    def test_a_known_reason_is_not_replaced(self):
        """Сервер лежит, и шапка уже говорит почему; его файл при этом не читается — причина важнее."""
        self.t = t = ya1.FakeHost()
        t.awg_off_srv = system.AwgOff("amnezia-awg2", "awg0", "/нет", "container", lambda p: p, down="exit code 1")
        self.go(t)
        self.assertEqual((self.e.target_error.key, self.e._unread), ("ev.awg_down", True))

    def test_stop_before_the_first_list(self):
        """И остановка панели не ставит набор без клиентов."""
        e = self.e
        e.traffic.save = lambda: None
        self.patch(e, "domain_rules_on", lambda st: True)
        for read, sets in ((False, 0), (True, 1)):
            e.target = self.t = tr.FakeRouter(tr.FakeSrv())
            e._listed = read
            e._hold_key = None
            with mock.patch.object(engine_mod, "RUN_DIR", self.dir_()):
                e.shutdown()
            self.assertEqual(len([s for s in self.t.net.seen if s[:2] == ["nft", "-f"]]), sets)

    def dir_(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        return d


def expected_after(mode):
    """Первый проход, прочитавший клиентов: цель панель уже видела, а правил этой сети ещё не ставила."""
    out = ya1.expected("fresh", "put", mode)
    out.insert(out.index("traffic.update"), "_probe_labels")
    return out


for _n in [x for x in dir(ya1.PassTest) if x.startswith("test_")]:         # чужие тесты — в своём файле
    setattr(NeverListedTest, _n, None)


# ----------------------------------------------------------------------------- Я6а.16, .17, Я13б.03: сервер на чужом порту
class WatchTest(Quiet):
    def setUp(self):
        super().setUp()
        self.patch(config, "DRY_RUN", False)
        self.now, self.held, self.mod = 1000.0, set(), {"loaded": True, "version": "3.1", "ok": True}
        self.patch(server, "clock", lambda: self.now)
        self.patch(engine_mod, "clock", lambda: self.now)                       # иначе phase() мерит временем работы самой машины
        self.patch(system, "udp_held", lambda: set(self.held))
        self.patch(system, "awg_off_load", lambda: {})
        self.patch(kernelmod, "STATE", os.path.join(self.dir(), "engine.json"))
        self.block = self.patch(kernelmod, "block", mock.Mock(return_value=None))
        self.e = Engine(store.Store(os.path.join(self.dir(), "state.json")))
        self.e.applied_hash = "h"
        self.e.module_info = lambda: self.mod
        self.e._stop_awg = mock.Mock()

    def watch(self, t, secs=0):
        self.now += secs
        return self.e._watch_server(t)

    def said(self):
        return [(x["msg"].key, str(x["msg"].p.get("error", ""))) for x in self.e.events]

    def test_someone_elses_port(self):
        """amneziawg-go, чей порт занят, изредка поднимает интерфейс на случайном: шапка зелёная, VPN нет ни у кого, и сам он не возвращался."""
        t = Host(self.dir(), port=56855)
        self.assertFalse(self.watch(t))
        self.assertIs(self.e._srv_up, False)                                    # шапка — не зелёная
        self.assertEqual(self.e.phase(), "server_restart")
        self.assertFalse(self.watch(t, server.SERVER_GRACE - 1))
        t.after = lambda: t.net.ports.update(awg0=51820)
        self.assertTrue(self.watch(t, 1))
        self.assertEqual((t.restarts, self.said()), (1, []))                    # «интерфейс пропал» — неправда
        self.assertFalse(self.watch(t, 10))
        self.assertEqual((t.restarts, self.e._srv_up, self.e._srv_down), (1, True, None))

    def test_the_moment_of_a_start(self):
        """Служба запускается: интерфейс уже есть, порта ещё нет. Перезапуск здесь ронял бы сервер, который и так встаёт."""
        t = Host(self.dir(), port=0)
        self.assertFalse(self.watch(t))
        self.assertFalse(self.watch(t, 10))
        t.net.ports["awg0"] = 51820
        self.assertFalse(self.watch(t, 10))
        t.net.ports["awg0"] = 0                                                 # через час его перезапустили снова: отсчёт с начала
        self.assertFalse(self.watch(t, 3600))
        self.assertEqual((t.restarts, self.said()), (0, []))

    def test_port_taken_by_another_program(self):
        """Порт заняла другая программа: сказать об этом один раз, пробовать раз в минуту, исправный модуль ядра не отключать; ушла — сразу."""
        self.held = {51820}
        for up in (False, True):
            t = Host(self.dir(), port=56855, up=up)
            t.after = mock.Mock(side_effect=system.SysError("Job for awg-quick@awg0.service failed"))
            self.e.events.clear()
            self.watch(t)
            self.now += server.SERVER_GRACE
            for n in range(1, 8):
                tries = t.restarts
                self.assertTrue(self.watch(t, 60) or up and n == 1)
                self.assertFalse(self.watch(t, 30))
                self.assertLessEqual(t.restarts - tries, 1)
            self.assertGreaterEqual(t.restarts, 7)
            self.assertEqual(self.said(), [("ev.server_start_failed", "srv.port_busy port=51820")])
            self.block.assert_not_called()
            self.assertIsNone(kernelmod.load().get("disabled"))
            self.held, tries = set(), t.restarts                                # до следующей попытки ещё полминуты, а порт свободен
            t.after = lambda t=t: (t.net.links.update(awg0=["10.8.1.1/24"]), t.net.ports.update(awg0=51820))
            self.assertTrue(self.watch(t, 1))
            self.assertEqual(t.restarts, tries + 1)
            self.assertFalse(self.watch(t, 10))
            self.assertEqual((self.e._srv_up, self.e._srv_held, len(self.e.events)), (True, None, 1))
            self.held = {51820}

    def test_free_again_while_it_is_up_on_a_random_port(self):
        """Порт занят, и попытка подняла сервер на случайном порту; порт освободился через секунды — поднимать сразу, а не ждать, пока выйдут
        полминуты «может быть, служба ещё запускается»: чей порт, уже известно (поймал host_e2e, один раз из трёх)."""
        self.held = {51820}
        t = Host(self.dir(), port=0, up=False)
        t.after = lambda: (t.net.links.update(awg0=["10.8.1.1/24"]), t.net.ports.update(awg0=43318))
        self.assertTrue(self.watch(t))
        self.assertFalse(self.watch(t, 2))                                      # порт всё ещё чужой: следующая попытка — через минуту
        self.assertEqual((t.restarts, self.e._srv_up), (1, False))
        self.held, t.after = set(), lambda: t.net.ports.update(awg0=51820)
        self.assertTrue(self.watch(t, 2))
        self.assertFalse(self.watch(t, 1))
        self.assertEqual((t.restarts, self.e._srv_up, self.said()), (2, True, [("ev.server_start_failed", "srv.port_busy port=51820")]))

    def test_said_again_when_it_is_taken_again(self):
        """Программа ушла, сервер поднялся, а потом порт заняли снова — это новая беда, о ней сказать; и модуль по-прежнему ни при чём."""
        t = Host(self.dir(), up=False)
        for _ in range(server.KERNEL_GIVE_UP):
            self.watch(t, 4000)                                                 # лежал и без чужой программы
        for n in range(1, 3):
            self.held = {51820}
            for _ in range(3):
                self.watch(t, 4000)
            t.net.links["awg0"] = ["10.8.1.1/24"]
            self.assertFalse(self.watch(t, 10))
            self.assertEqual([k for k, _ in self.said()].count("ev.server_start_failed"), n)
            del t.net.links["awg0"]
        self.held = set()
        self.assertTrue(self.watch(t, 10))
        self.assertEqual(self.said()[-1][0], "ev.server_iface_gone")            # а теперь пропал сам
        self.block.assert_not_called()

    def test_the_module_after_a_busy_port(self):
        """Порт освободился, а сервер так и не встал — вот теперь считать перезапуски: занятый порт в них не входит."""
        self.held = {51820}
        t = Host(self.dir(), up=False)
        for _ in range(5):
            self.watch(t, 60)
        self.held = set()
        for n in range(server.KERNEL_GIVE_UP + 1):
            self.assertEqual(self.block.call_count, 0, n)
            self.watch(t, 4000)
        self.block.assert_called_once()
        self.assertEqual([k for k, _ in self.said()], ["ev.server_start_failed", "ev.server_iface_gone", "ev.server_iface_gone", "ev.kernel_disabled"])

    def test_a_container_holds_its_port_itself(self):
        """Порт контейнера слушает сам Docker — «занят другой программой» там всегда: дорога прежняя."""
        self.held = {51820}
        t = types.SimpleNamespace(kind="container", iface="awg0", conf_path="/c", read_file=lambda p: CONF, is_up=lambda: False, restart=mock.Mock())
        self.patch(system, "awg_is_off", lambda t: False)
        self.watch(t)
        self.assertFalse(self.watch(t, server.SERVER_GRACE - 1))
        self.assertTrue(self.watch(t, 1))
        self.assertEqual(self.said(), [("ev.server_iface_gone", "")])
        up = types.SimpleNamespace(kind="container", iface="awg0", is_up=lambda: True)          # и порт внутри него не спрашивают
        self.assertFalse(self.watch(up))
        self.assertIs(self.e._srv_up, True)

    def test_own_port(self):
        root = self.dir()
        for conf, port, want in ((CONF, 51820, True), (CONF, 51821, False), (CONF, 0, False), (CONF.replace("ListenPort = 51820\n", ""), 4, True),
                                 (CONF.replace("51820", "51820 # main"), 51820, True)):
            t = Host(root, conf, port)
            self.assertEqual((t.own_port(), t._iface_now()), (want, want), (conf, port))
        t = Host(root, up=False)
        self.assertEqual((t.own_port(), t._iface_now()), (True, False))         # не ответили о порте — не повод перезапускать

    def test_module_that_never_unloads(self):
        """rmmod завис: ошибка вылетала из прохода раньше перезапуска, и сервер лежал до перезагрузки, сколько бы ни ждали (Я13б.03)."""
        root = self.dir()
        self.patch(kernelmod.webfront, "host_path", lambda p: root + p)
        self.block.side_effect = lambda: UNPATCHED()
        slow = mock.Mock(side_effect=subprocess.TimeoutExpired(["rmmod", "amneziawg"], 30))
        self.patch(selfupdate, "_host", slow)
        t = Host(self.dir(), up=False)
        for _ in range(server.KERNEL_GIVE_UP + 3):
            self.watch(t, 4000)
        self.assertEqual((t.restarts, slow.call_count), (server.KERNEL_GIVE_UP + 3, 1))
        self.assertIn("rmmod", kernelmod.load()["disabled"]["error"])
        self.assertEqual([k for k, _ in self.said() if "kernel" in k], ["ev.kernel_disabled_reboot"])
        self.e.target = t                                                       # и «Выбрать amneziawg-go» руками: выбор записан, сервер запущен
        t.start = t.stop = mock.Mock()
        kernelmod.update(disabled=None)
        self.assertEqual(self.e.switch_engine("go"), {"action": "restarted", "reboot": True})
        self.assertEqual((kernelmod.load()["choice"], t.start.call_count), ("go", 2))

    def test_the_choice_of_the_engine(self):
        """Выбрали amneziawg-go сами — ни «модуль пропал», ни «панель отключила модуль»; модуль старый — «Установить» его ставит, а не перезапускает сервер."""
        kernelmod.update(seen="3.1", lost=1.0, disabled={"at": 1.0})
        self.e.target = t = Host(self.dir())
        t.start = t.stop = mock.Mock()
        self.e.switch_engine("go")
        self.assertEqual({k: v for k, v in kernelmod.load().items() if v}, {"choice": "go"})
        with mock.patch.object(kernelmod, "start") as start:
            self.mod = {"loaded": True, "version": "1.0", "ok": False}
            self.assertEqual(self.e.switch_engine("kernel"), {"action": "install"})
        start.assert_called_once_with()


UNPATCHED = kernelmod.block


# ------------------------------------------------------------------------------------------- Я6а.06: порт WireGuard
class WgPortTest(Quiet):
    def test_a_file_without_a_port_is_an_error_not_a_circle(self):
        """Порт не прочитался — среди опубликованных его нет никогда: контейнер пересоздавался дважды в секунду, без конца."""
        d = self.dir()
        self.patch(config, "HOST_ROOT", d)
        for line in ("", "ListenPort = 0\n", "ListenPort = 70000\n", "ListenPort = порт\n"):
            self.file(d, "opt", config.WG_IFACE + ".conf", data=CONF.replace("ListenPort = 51820\n", line))
            asked = self.patch(system, "docker_api", mock.Mock())
            self.patch(system, "docker_get", mock.Mock(return_value={}))
            for go in (lambda: wginput.ensure({}, "10.8.9.0/24", lambda n: "", hd="/opt"), lambda: wginput.make_off("/opt", "10.8.9.0/24")):
                with self.assertRaises(system.SysError) as cm:
                    go()
                self.assertEqual((cm.exception.msg.key, cm.exception.msg.p["file"]), ("sys.wg_bad_conf", f"/opt/{config.WG_IFACE}.conf"), line)
            asked.assert_not_called()
        for line in ("ListenPort = 1\n", "ListenPort = 65535 # main\n"):
            self.file(d, "opt", config.WG_IFACE + ".conf", data=CONF.replace("ListenPort = 51820\n", line))
            self.assertIsNotNone(wginput.make_off("/opt", "10.8.9.0/24")[0])


# ------------------------------------------------------------------------- Я13б.19: смена порта и запуск — что ещё не сторожил никто
class PortChangeRestTest(ya1.DockerFixture):
    """Остаток к ya1.PortChangeTest: ошибка в любом из этих мест оставляла все быстрые проверки зелёными."""

    def change(self, image="sha256:0", on_disk=False, **kw):
        self.d.cs.clear()
        c = self.d.add(ya1.NAME, ports=[4242], files={ya1.CONF: "NEW"}, mounts=[{"Destination": ya1.DIR, "Type": "bind", "Source": "/x"}] if on_disk else ())
        c.update(image=image, **kw)
        system.recreate_with_port(ya1.NAME, ya1.DIR, "awg0", 4242, 4343, "OLD")
        return self.d.cs[0]

    def test_only_a_snapshot_of_its_own_goes(self):
        """Образ прошлой смены порта больше не нужен; образ самого сервера — нужен, и снимок, на котором работает новый контейнер, тоже."""
        snap = system.PORT_IMAGE + ":20260101-000000"
        for image, on_disk in (("amnezia-awg2", False), ("amnezia-awg2", True), (snap, True)):
            self.d.images[image] = {}
            self.change(image, on_disk)
            self.assertIn(image, self.d.images, (image, on_disk))

    def test_no_autostart_before_the_stop(self):
        """Питание пропало между «остановить» и «переименовать»: с автозапуском прежний контейнер встал бы с конфигом нового порта."""
        with mock.patch.object(system, "_docker_stop", side_effect=lambda name: seen.append(self.d.get(name)["policy"])):
            seen = []
            self.change()
        self.assertEqual(seen, ["no"])

    def test_the_place_in_other_networks_stays(self):
        self.assertEqual(self.change(nets=["bridge", "lan"], want={"lan": "10.0.0.5"})["want"], {"lan": "10.0.0.5"})

    def test_container_that_published_nothing(self):
        self.assertEqual(self.change(ports=[])["ports"], [4343])

    def test_pass_without_a_port_change(self):
        """Отметки нет — почти всегда: ни ошибки (она обрывала бы каждый проход), ни вопроса к Docker; чужую отметку не трогать."""
        self.d.add(ya1.NAME)
        system._port_mark_done(ya1.NAME)
        self.assertEqual(self.d.log, [])
        system._port_mark({"old": "amnezia-awg-old-20260101-000000"})
        system._port_mark_done(ya1.NAME)
        self.assertEqual((self.d.log, len(os.listdir(self.data))), ([], 1))

    def test_other_servers(self):
        t = Host(self.data)
        t.change_port(4242, 4343, "OLD")
        self.assertEqual(t.restarts, 1)
        t = system.WgTarget.__new__(system.WgTarget)
        t.name = "awg-router-wg"
        with mock.patch.object(wginput, "recreate") as f:
            t.change_port(4242, 4343, "OLD")
        f.assert_called_once_with("awg-router-wg")

    def test_start_on_the_host(self):
        t = Host(self.data, up=False)
        for unit in (True, False):
            seen = []

            def native(cmd, unit=unit, seen=seen, **kw):
                seen.append(" ".join(cmd[:2]))
                return subprocess.CompletedProcess(cmd, 0 if unit or cmd[0] != "systemctl" else 1, "", "")
            t.native = native
            with mock.patch.object(t, "is_up", return_value=True):
                t.start()
            self.assertEqual(seen, ["systemctl cat", "systemctl start"] if unit else ["systemctl cat", "awg-quick up"])


if __name__ == "__main__":
    unittest.main()
