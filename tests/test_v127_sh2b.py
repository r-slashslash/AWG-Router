"""1.27.0, решения проверки Ш, часть 2, сторона панели: запасные порты UDP прокси SOCKS5 (Ш2.01) — какие брать, как передать, файрвол, и
как они уступают серверам VPN; место правил порта среди чужих (Ш2.07), файрвол, который меняют в тот же миг (Ш2.08), новый порт
занят (Ш2.09). Программа входа — настоящая, в своём потоке; порты — настоящие. Каждая защита — тестом, который краснеет при её
поломке (проверено ломкой)."""
import ast
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from app import config, socksbox, socksinput as si, system, users, wginput  # noqa: E402
from app.engine import HOST_NAT_EVERY  # noqa: E402
import test_v127_ch5b as cb  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_sh2 as sh2  # noqa: E402
import test_v127_socks as ts  # noqa: E402

tcp, udp, window = sh2.tcp, sh2.udp, sh2.window
BOTH, LOCAL, NET, BAN, S = cb.BOTH, cb.LOCAL, cb.NET, cb.BAN, cb.S


# ------------------------------------------------------------------------- какие порты
class WhichTest(unittest.TestCase):
    def test_reserve(self):
        self.assertEqual(socksbox.reserve(4777), list(range(4778, 4786)))
        self.assertEqual(socksbox.reserve(4777, [4780, None, 0, 4777]), [4778, 4779, *range(4781, 4786)])     # порт сервера VPN
        self.assertEqual(socksbox.reserve(45), [46, 47, 48, 49, 50, 51, 52])                                  # 53 — DNS
        self.assertNotIn(5353, socksbox.reserve(5350))
        self.assertEqual(socksbox.reserve(65530), list(range(65531, 65536)))
        self.assertEqual(socksbox.reserve(65535), [])

    def test_random_port_has_room(self):
        """Случайный порт новой установки — где свободны и все запасные; таких нет — любой свободный."""
        used = set(range(1000, 10000)) - set(range(7000, 7010))
        self.assertEqual({socksbox.pick_port(used=used) for _ in range(40)}, {7000, 7001})
        self.assertIn(socksbox.pick_port(avoid=[7008], used=used), range(7000, 7010))
        self.assertIn(socksbox.pick_port(used=used | {7005}), {7000, 7001, 7002, 7003, 7004, 7006, 7007, 7008, 7009})

    def test_the_view_names_the_last(self):
        from app import awgserver, hostnet
        for port, last in ((4777, 4785), (65533, 65535), (65535, 65535)):
            e = mock.Mock(target=mock.Mock(kind="router"))
            e.store.snapshot.return_value = {"settings": {"socks": {"on": True}}}
            sc = awgserver.parse(f"[Interface]\nAddress = 10.8.3.1/24\nListenPort = {port}\n")
            with mock.patch.object(socksbox, "host_dir", return_value="/x"), mock.patch.object(socksbox, "read_conf", return_value=sc), \
                    mock.patch.object(users, "server_of", return_value=None), mock.patch.object(socksbox, "local_hosts", return_value=[]), \
                    mock.patch.object(hostnet, "udp6_listening", return_value=True):
                self.assertEqual(users.ServerManager(e).socks_view()["udp_last"], last)

    def test_the_hint_names_them(self):
        import test_v127_p4b as p4b
        out = p4b.page("return viewServer();", {"udp_last": 4785})
        self.assertIn("4777–4785", out[out.index("srv.socks_port_hint"):][:140])
        out = p4b.page("return viewServer();", {"udp_last": 4777})
        self.assertNotIn("4777–", out)


# ------------------------------------------------------------------------- файрвол: тексты
class FirewallTextTest(unittest.TestCase):
    UDP = (4778, 4779, 4781)

    def test_rules(self):
        r = socksbox.fw_rules(4777, BOTH, self.UDP)
        self.assertEqual([re.search(r"-p (\w+) --dport (\S+)", x).groups() for x in r["iptables"]],
                         [("tcp", "4777"), ("udp", "4777:4779"), ("udp", "4781")])
        self.assertEqual(len(socksbox.fw_rules(4777, LOCAL, range(4778, 4786))["iptables"]), 10)      # не больше, чем без запасных
        self.assertEqual(socksbox.fw_rules(4777, BOTH, ()), socksbox.fw_rules(4777, BOTH))

    def test_table(self):
        """Одна «Из локальной сети»: запасные закрыты той же таблицей — но только UDP: TCP того же номера чужой."""
        t = socksbox.fw_ruleset(4777, LOCAL, (7400,), (4778, 4779, 7401))
        self.assertIn('meta l4proto { tcp, udp } th dport { 4777, 7400 } jump sport comment "awgr-socks-4777-local"', t)
        self.assertIn('udp dport { 4778, 4779, 7401 } jump sport comment "awgr-socks-4777-local"', t)
        self.assertNotIn("udp dport", socksbox.fw_ruleset(4777, LOCAL))
        self.assertIn("udp dport 4778 jump", socksbox.fw_ruleset(4777, LOCAL, udp=(4778, 4777)))
        self.assertIsNone(socksbox.fw_ruleset(4777, BOTH, udp=(4778,)))

    def test_old_ones_are_only_closed(self):
        """Прежние запасные, которых программа ещё не отпустила, — в таблице, а открывать их правилом INPUT незачем."""
        nft, cmds = [], []
        with mock.patch.object(socksbox, "_nft_host", side_effect=nft.append):
            socksbox.fw_sync(4777, LOCAL, native=lambda c, **k: cmds.append(c[-1]) or tr.cp("AWGR_FW iptables\n-P INPUT DROP\n"),
                             also=(7400,), udp=(4778,), old_udp=(7401,))
        self.assertIn("udp dport { 4778, 7401 }", nft[0])
        self.assertIn("--dport 4777:4778 ", cmds[1])
        self.assertNotIn("740", cmds[1])

    def test_a_ban_on_a_reserve(self):
        """Чужое правило о запасном порте UDP — тоже о порте прокси; TCP этого номера — нет."""
        want = socksbox.fw_rules(4777, BOTH, (4778,))["iptables"]

        def at(*rules):
            return int(re.search(r"-I INPUT (\d+)", socksbox._fw_restore(S(*rules), want, 4777, (4778,))).group(1))
        self.assertEqual(at("-p udp -m udp --dport 4778 -j DROP", BAN), 1)
        self.assertEqual(at("-p tcp -m tcp --dport 4778 -j DROP", BAN), 3)
        self.assertEqual(at("-p udp -m udp --dport 4779 -j DROP", BAN), 3)


class ScanRulesTest(unittest.TestCase):
    """Ш2.07: правило, которого обычное подключение не касается или которое ничего не решает, — не «отказ любому»: запреты по адресу
    ниже него действуют и на порт прокси."""

    def at(self, *rules):
        t = socksbox._fw_restore(S(*rules, "-j DROP"), cb.WANT, 4777)
        return int(re.search(r"-I INPUT (\d+)", t).group(1))

    def test_passed_by(self):
        full = "FIN,SYN,RST,PSH,ACK,URG"
        for rule in (f"-p tcp -m tcp --tcp-flags {full} NONE -j DROP", f"-p tcp -m tcp --tcp-flags {full} {full} -j DROP",
                     "-p tcp -m tcp --tcp-flags ALL ALL -j DROP", "-p tcp -m tcp --tcp-flags FIN,SYN FIN,SYN -j DROP",
                     "-p tcp -m tcp --tcp-flags SYN,RST SYN,RST -j DROP", f"-p tcp -m tcp --tcp-flags {full} FIN,PSH,URG -j DROP",
                     "-p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate NEW -j DROP",
                     "-p tcp ! --syn -m state --state NEW -j DROP", "-f -j DROP", "-m conntrack --ctstate INVALID,UNTRACKED -j DROP",
                     f"-p tcp -m tcp --tcp-flags {full} NONE -j LOGDROP",
                     "-j MARK --set-xmark 0x7/0xffffffff", "-j CONNMARK --save-mark", "-p tcp -j SET --add-set seen src",
                     "-p tcp -j TCPMSS --clamp-mss-to-pmtu", "-j TRACE"):
            self.assertEqual(self.at(rule, BAN), 3, rule)

    def test_may_refuse_anyone(self):
        """Первый пакет обычного подключения — один SYN: правило, которого он касается, — по-прежнему отказ любому. Пределы —
        тоже (решение владельца: порт открывает панель)."""
        for rule in ("-p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP", "-p tcp --syn -j DROP", "! -f -j DROP",
                     "-p tcp -m tcp ! --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP", "-p tcp -m tcp --tcp-flags RST,ACK NONE -j DROP",
                     "-m conntrack --ctstate NEW -j DROP", "-m conntrack --ctstate INVALID,NEW -j DROP",
                     "-p tcp --syn -m hashlimit --hashlimit-above 90/sec --hashlimit-mode srcip --hashlimit-name x -j DROP",
                     "-p tcp --syn -m connlimit --connlimit-above 90 --connlimit-mask 32 -j REJECT", "-j NFQUEUE --queue-num 0", "-j SYNPROXY"):
            self.assertEqual(self.at(rule, BAN), 1, rule)

    def test_still_a_ban(self):
        self.assertEqual(self.at("-s 192.0.2.1/32 -p tcp --syn -j DROP"), 2)

    def test_a_comment_is_not_a_rule(self):
        """Ш2.13: слова пометки в кавычках — не само правило."""
        self.assertEqual(self.at('-p tcp -m tcp --dport 22 -m comment --comment "no -s 198.51.100.9 -j DROP here" -j ACCEPT'), 1)
        self.assertEqual(self.at('-m comment --comment "not for -s 198.51.100.9" -j DROP', BAN), 1)


class RaceTest(unittest.TestCase):
    """Ш2.08: файрвол сервера меняют между нашим чтением и записью — подделка iptables, которая хранит правила."""

    def setUp(self):
        self.rows, self.writes, self.between, self.refuse = ["-j DROP"], 0, [], 0
        p = mock.patch.object(socksbox, "_nft_host")
        p.start()
        self.addCleanup(p.stop)

    def native(self, cmd, **kw):
        if "-restore" not in cmd[-1]:
            return tr.cp("\n".join(["AWGR_FW iptables", "-P INPUT DROP", *(f"-A INPUT {r}" for r in self.rows)]) + "\n")
        if self.between:
            self.between.pop(0)()
        self.writes += 1
        if self.refuse:
            self.refuse -= 1
            return subprocess.CompletedProcess(cmd, 1, "iptables-restore: line 2 failed: Index of insertion too big", "")
        rows = list(self.rows)
        for ln in shlex.split(cmd[-1])[2].splitlines()[1:-1]:
            op, _, r = ln.split(" ", 2)
            if op == "-D":
                if r not in rows:
                    return subprocess.CompletedProcess(cmd, 1, "iptables-restore: line 2 failed", "")
                rows.remove(r)
            else:
                n, r = r.split(" ", 1)
                if int(n) > len(rows) + 1:
                    return subprocess.CompletedProcess(cmd, 1, "iptables-restore: line 2 failed: Index of insertion too big", "")
                rows.insert(int(n) - 1, r)
        self.rows = rows
        return tr.cp()

    def sync(self):
        return socksbox.fw_sync(4777, BOTH, native=self.native)

    def mine(self):
        return [i for i, r in enumerate(self.rows) if "awgr-socks" in r]

    def test_a_ban_meanwhile(self):
        """fail2ban добавил запрет первой строкой: наши встали бы над прежним последним запретом — переставлены сразу."""
        self.rows = [BAN, "-j DROP"]
        self.between = [lambda: self.rows.insert(0, "-s 203.0.113.5/32 -j DROP")]
        done = self.sync()
        self.assertEqual((self.mine(), self.writes), ([2, 3], 2))
        self.assertFalse([x for x in done if x.startswith(socksbox.FW_FAILED)])
        self.assertEqual((self.sync(), self.writes), (done[:1], 2))      # стоит — больше не пишем

    def test_rules_flushed_meanwhile(self):
        """Человек сбросил правила: отказ «номер строки слишком большой» — не тревога, со второго раза встало."""
        self.rows = [BAN, "-s 203.0.113.5/32 -j DROP", "-j DROP"]
        self.between = [self.rows.clear]
        done = self.sync()
        self.assertEqual((self.mine(), self.writes), ([0, 1], 2))
        self.assertFalse([x for x in done if x.startswith(socksbox.FW_FAILED)])

    def test_refused_for_good(self):
        """Не встало и с третьего раза — отказ, словами самой программы."""
        self.refuse = 9
        done = self.sync()
        self.assertEqual(self.writes, socksbox.FW_TRIES)
        self.assertEqual(done[-1], socksbox.FW_FAILED + "iptables: iptables-restore: line 2 failed: Index of insertion too big")

    def test_changed_every_time(self):
        self.rows = [BAN, "-j DROP"]
        self.between = [lambda i=i: self.rows.insert(0, f"-s 203.0.113.{i}/32 -j DROP") for i in range(9)]
        self.assertTrue(self.sync()[-1].startswith(socksbox.FW_FAILED))
        self.assertEqual(self.writes, socksbox.FW_TRIES)


@unittest.skipUnless(cb.ROOT_ONLY, "real iptables in a namespace of its own: root")
class RealFirewallTest(cb.PlaceRealTest):
    """Настоящие iptables (оба вида) и nft в своём сетевом пространстве: запасные порты и правила против сканеров."""

    def run_one(self):
        more = tuple(range(7347, 7355))
        sh = lambda x: self.native(["sh", "-c", x])  # noqa: E731
        ban = "-s 198.51.100.7/32 -j DROP"
        for first in ("-p tcp --tcp-flags ALL NONE -j DROP", "-p tcp ! --syn -m conntrack --ctstate NEW -j DROP", "-f -j DROP",
                      "-j MARK --set-mark 7"):
            sh(f"iptables -F INPUT; iptables -A INPUT {first}; iptables -A INPUT {ban}; iptables -A INPUT -j DROP")
            done = socksbox.fw_sync(7346, BOTH, native=self.native, udp=more)
            self.assertFalse([x for x in done if x.startswith(socksbox.FW_FAILED)], first)
            r = self.rules()
            self.assertEqual((len(r), r[1:]), (5, [ban, "OURS", "OURS", "-j DROP"]), first)
            self.assertEqual(len(socksbox.fw_sync(7346, BOTH, native=self.native, udp=more)), 1)      # стоит — не трогать
        out = self.native(["iptables", "-S", "INPUT"]).stdout
        self.assertIn("--dport 7346:7354 ", out)
        self.assertNotIn("-p tcp -m tcp --dport 7346:", out)
        socksbox.fw_sync(7346, BOTH, native=self.native, udp=more[1:])          # запасной порт заняли — правило уже
        self.assertEqual(self.rules().count("OURS"), 3)
        with mock.patch.object(system, "run", return_value=tr.cp(rc=1)):
            self.assertEqual(socksbox.fw_drop(native=self.native), ["the SOCKS5 port's INPUT rules are removed"])
        self.assertEqual(len(self.rules()), 3)
        sh("for T in iptables ip6tables; do $T -F; $T -X; done")

    @unittest.skipUnless(shutil.which("nft"), "nft")
    def test_the_table(self):
        text = socksbox.fw_ruleset(7346, LOCAL, (7400,), (*range(7347, 7355), 7401))
        p = subprocess.run(["nsenter", "-t", str(self.ns.pid), "-n", "--", "sh", "-c", "nft -f - && nft list chain inet awgr_sport input"],
                           input=text, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("udp dport { 7347", p.stdout)


# ------------------------------------------------------------------------- проход с настоящей программой
class PassTest(unittest.TestCase):
    """Движок панели и настоящая программа входа: сокет управления — настоящий, файрвол — подделка, которая помнит, что просили."""

    def setUp(self):
        self.box = ts.Box(ts.users_cfg({"anna": ("pw-anna-1234567890ab", ts.A1)}), listen=False)
        self.addCleanup(self.box.close)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.port = window()
        self.conf(self.port)
        self.awg_port, self.alive = 0, True
        os.makedirs(os.path.join(self.d, "run"), exist_ok=True)
        shutil.copy(self.box.conf, os.path.join(self.d, "run", socksbox.INPUT_CONF))
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(config, "SOCKS_HOST_DIR", self.d),
                  mock.patch.object(socksbox, "ctl_path", lambda hd: self.box.ctl if self.alive else "/nowhere/ctl.sock")):
            p.start()
            self.addCleanup(p.stop)
        self.e = tr.eng()
        self.e.wake = threading.Event()
        self.addCleanup(mock.patch.stopall)
        self.fw = mock.patch.object(socksbox, "fw_sync", side_effect=lambda *a, **k: ["x"]).start()
        mock.patch.object(socksbox, "fw_nft_ok", return_value=True).start()
        self.drop = mock.patch.object(socksbox, "fw_drop", return_value=[]).start()
        self.srv = mock.Mock(key="k", hd=self.d, pid=os.getpid())
        self.t = mock.Mock(kind="router", socks=self.srv, socks_net=NET)
        mock.patch.object(self.e, "_socks_avoid", side_effect=lambda t, w: [config.PANEL_PORT, self.awg_port]).start()
        self.clock = 1000.0
        mock.patch("app.engine.server.time", mock.Mock(time=lambda: self.clock, monotonic=lambda: self.clock)).start()

    def conf(self, port):
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(cb.SCONF.replace("4777", str(port)))

    def run_pass(self, acc=BOTH, known=True, ready=True):
        e = self.e
        e._socks_fw_ok = e._socks_fresh = False             # как в начале _sync_socks_input
        e._socks_reserve(self.t, self.d, None, known)
        e._socks_fw(tr.st(socks={"on": True, "accept": acc}), self.d)
        if ready:
            e._socks_guarded, e.ruleset = "k", f"… {NET} …"
            e._sync_socks_port(self.t)
        return self.has()

    def has(self):
        s = self.box.call(self.box.srv.stats)
        return s["tcp"], s["udp"]

    def all(self, port=None, but=()):
        p = port or self.port
        return [p], [x for x in range(p, p + 9) if x not in but]

    def events(self):
        return cb.keys_of(self.e.event)

    def test_handed_together_and_once(self):
        self.assertEqual(self.run_pass(), self.all())
        self.assertEqual(self.fw.call_args, mock.call(self.port, BOTH, udp=tuple(range(self.port + 1, self.port + 9))))
        with mock.patch.object(socksbox, "hand_port") as hp:
            for _ in range(3):
                self.clock += HOST_NAT_EVERY
                self.assertEqual(self.run_pass(), self.all())
            hp.assert_not_called()
        self.assertEqual(self.events(), [])

    def test_a_busy_one_is_left_out(self):
        """Запасной порт держит другая программа: без него — и ни правилом, ни таблицей панель его не трогает; освободился —
        взят через минуту, остальные при этом не тронуты."""
        with udp(self.port + 3):
            self.assertEqual(self.run_pass(), self.all(but=[self.port + 3]))
            self.assertNotIn(self.port + 3, self.fw.call_args.kwargs["udp"])
        self.assertEqual(self.run_pass(), self.all(but=[self.port + 3]))
        ids = self.box.call(lambda: set(self.box.srv.ids))
        self.clock += HOST_NAT_EVERY
        self.assertEqual(self.run_pass(), self.all())
        self.assertTrue(ids < self.box.call(lambda: set(self.box.srv.ids)))

    def test_taken_between_the_check_and_the_hand(self):
        """Запасной заняли между проверкой и передачей: правило, которое его открывало, следующий же проход убирает."""
        with mock.patch.object(socksbox, "udp_free", return_value=True), udp(self.port + 1):
            self.run_pass()
            self.assertIn(self.port + 1, self.fw.call_args.kwargs["udp"])
            self.assertEqual(self.run_pass(), self.all(but=[self.port + 1]))
            self.assertNotIn(self.port + 1, self.fw.call_args.kwargs["udp"])

    def test_ports_of_the_vpn_servers(self):
        """Порт AmneziaWG — не запасной и тогда, когда его никто не слушает: сервер сейчас запускается или выключен. Порт
        вписали потом — отдан."""
        self.awg_port = self.port + 2
        self.assertEqual(self.run_pass(), self.all(but=[self.port + 2]))
        self.awg_port = self.port + 5
        self.clock += HOST_NAT_EVERY
        self.assertEqual(self.run_pass(), self.all(but=[self.port + 5]))
        udp(self.port + 5).close()

    def test_unread_server_takes_none(self):
        """Конфиг AmneziaWG не прочитался (контейнер перезапускается): его порт неизвестен — новых запасных не брать, стоящие
        остаются; прочитался — следующим же проходом."""
        self.assertEqual(self.run_pass(known=False), ([self.port], [self.port]))
        self.assertEqual(self.run_pass(), self.all())
        self.clock += HOST_NAT_EVERY
        self.assertEqual(self.run_pass(known=False), self.all())

    def test_gives_way_to_a_vpn_server(self):
        """Порт из запасных вписали серверу VPN: общая проверка портов его освобождает, и проход не берёт его обратно, пока
        конфиг пишется и сервер перезапускается. Не сохранили — через минуту он снова запасной. Порт прокси не отдаётся."""
        self.run_pass()
        p = self.port + 4
        self.assertIsNone(wginput.port_problem(p, 51820))
        for _ in range(3):                                   # сервер VPN ещё не поднялся: порт свободен, но уже его
            self.assertEqual(self.run_pass(), self.all(but=[p]))
        with udp(p):
            for _ in range(3):
                self.assertEqual(self.run_pass(), self.all(but=[p]))
                self.clock += 10
            self.assertNotIn(p, self.fw.call_args.kwargs["udp"])
        self.clock += HOST_NAT_EVERY
        self.assertEqual(self.run_pass(), self.all())
        self.assertEqual(wginput.port_problem(self.port, 51820).key, "srv.port_busy")
        with udp(self.port + 12):
            self.assertEqual(wginput.port_problem(self.port + 12, 51820).key, "srv.port_busy")      # чужая программа
        self.assertEqual(wginput.port_problem(p, 51820, others=[p]).key, "srv.port_busy")           # порт другого протокола
        self.assertEqual(self.has(), self.all())
        self.alive = False
        self.assertEqual(wginput.port_problem(p, 51820).key, "srv.port_busy")                       # программа не ответила

    def test_from_a_backup(self):
        """Порт сервера из копии — из запасных прокси: берётся, старые конфиги клиентов работают."""
        from app.api import backup
        self.run_pass()
        p = self.port + 6
        self.assertEqual(backup._free_port(p, 51820, [self.port], wginput.udp_ports_in_use(("/proc/net/udp", "/proc/net/udp6"))), p)
        self.assertEqual(self.has(), self.all(but=[p]))

    def test_the_program_restarted(self):
        """Программа только что запущена, портов у неё нет: порт прокси — сразу, запасные — следующим проходом (он разбужен), а не
        через минуту, и по новой проверке."""
        self.run_pass()
        self.e.wake.clear()
        self.box.call(self.box.srv.set_listeners, [])
        self.assertEqual(self.run_pass()[0], [self.port])
        self.assertTrue(self.e.wake.is_set())
        self.assertEqual(self.run_pass(), self.all())

    def panel_restart(self):
        for k in ("_socks_prog_ports", "_socks_prog_udp", "_socks_fw_key", "_socks_spare", "_socks_fresh", "_socks_mute"):
            self.e.__dict__.pop(k, None)

    def test_a_panel_restart_takes_nothing_away(self):
        """Панель перезапустилась: запасные порты «заняты» — самой программой. Связки вторых логинов живут, файрвол — со всеми
        портами с первого прохода; и когда программа ответила не сразу."""
        self.run_pass()
        ids = self.box.call(lambda: set(self.box.srv.ids))
        self.panel_restart()
        self.assertEqual(self.run_pass(), self.all())
        self.assertEqual(self.fw.call_args, mock.call(self.port, BOTH, udp=tuple(range(self.port + 1, self.port + 9))))
        for known in (True, False):
            self.panel_restart()
            self.alive = False
            self.e._socks_fw_ok = self.e._socks_fresh = False
            self.e._socks_reserve(self.t, self.d, None, known)
            self.alive = True
            self.e._socks_fw_ok, self.e._socks_guarded, self.e.ruleset = True, "k", f"… {NET} …"
            self.e._sync_socks_port(self.t)
            self.assertEqual(self.has(), self.all())
            self.run_pass()
            self.assertEqual(self.fw.call_args.kwargs["udp"], tuple(range(self.port + 1, self.port + 9)))
        self.assertEqual(self.box.call(lambda: set(self.box.srv.ids)), ids)

    def test_a_pause_of_the_program_takes_nothing_away(self):
        """Программа один проход не ответила и ответила снова: запасные порты всё это время её — файрвол их не закрывает ни на
        один проход."""
        self.run_pass()
        self.alive = False
        with mock.patch.object(self.e, "_socks_wait"):
            self.run_pass()
        self.alive = True
        self.assertEqual(self.run_pass(), self.all())
        for c in self.fw.call_args_list:
            self.assertEqual(c.kwargs.get("udp"), tuple(range(self.port + 1, self.port + 9)))

    def test_new_port_among_the_reserve(self):
        """Порт прокси сменили на один из его запасных: для UDP он уже у программы, и это не «занят другой программой»."""
        self.run_pass()
        for new in (self.port + 3, self.port + 1, self.port + 9):
            self.conf(new)
            self.assertEqual(self.run_pass(LOCAL), self.all(new))
            kw = self.fw.call_args.kwargs
            self.assertEqual(kw["udp"], tuple(range(new + 1, new + 9)))
            self.assertEqual(len(kw["also"]), 1)            # прежний порт и прежние запасные закрыты той же таблицей
            self.assertFalse(set(kw.get("old_udp", ())) & {new, *kw["udp"]})
            self.run_pass(LOCAL)
            self.assertEqual(self.fw.call_args, mock.call(new, LOCAL, udp=kw["udp"]))
        self.assertEqual(self.events(), [])

    def test_after_a_panel_restart(self):
        """Панель перезапустилась и портов программы не помнит, а порт прокси сменили на запасной: TCP свободен, UDP держит
        сама программа — не «чужой». TCP держит чужая — «чужой»."""
        self.run_pass()
        new = self.port + 2
        self.conf(new)
        self.panel_restart()
        with tcp(new):
            self.e._socks_prog_ports, self.e._socks_prog_udp = set(), set()
            self.assertEqual(self.e._socks_holder(self.d, new)[0], "other")
            self.e._socks_prog_ports, self.e._socks_prog_udp = set(), set()
        self.assertEqual(self.e._socks_holder(self.d, new)[0], "free")
        self.panel_restart()
        self.assertEqual(self.run_pass(), self.all(new))

    def test_sockets_did_not_arrive(self):
        """Ш2.03: программа порт не взяла (дескрипторы кончились) — прежний работает, следующий проход передаёт снова."""
        self.run_pass()
        self.conf(self.port + 10)
        with mock.patch.object(socket, "send_fds", lambda s, d, fds: s.sendall(d[0])):
            self.assertEqual(self.run_pass(), self.all())
        self.assertEqual(self.run_pass(), self.all(self.port + 10))
        self.assertEqual(self.events(), [])

    # --- Ш2.09
    def test_the_new_port_is_taken(self):
        """Сменили порт, а новый занят другой программой: файрвол остаётся на прежнем, который программа слушает, — закрытый не
        открывается интернету, открытый работает; новый освободился — переехали."""
        for acc in (LOCAL, BOTH):
            with self.subTest(acc):
                was, new = self.port, self.port + 10
                self.conf(was)
                self.assertEqual(self.run_pass(acc), self.all(was))
                self.run_pass(acc)
                self.drop.reset_mock()
                self.conf(new)
                with tcp(new):
                    for _ in range(3):
                        self.assertEqual(self.run_pass(acc), self.all(was))
                        self.assertEqual(self.fw.call_args, mock.call(was, acc, udp=tuple(range(was + 1, was + 9))))
                        self.assertFalse(self.e._socks_fw_ok)
                    self.drop.assert_not_called()
                    self.assertEqual(self.events(), ["ev.socks_port_failed"])
                self.assertEqual(self.run_pass(acc), self.all(new))
                self.assertEqual(self.fw.call_args.args, (new, acc))
                self.e.event.reset_mock()
                self.e._socks_port_fail = None

    def test_taken_right_at_the_hand(self):
        """Новый порт заняли между проверкой и передачей: файрвол уже переехал на него — возвращается на прежний."""
        self.run_pass(LOCAL)
        new = self.port + 10
        self.conf(new)
        with mock.patch.object(self.e, "_socks_holder", return_value=("free", None)), tcp(new):
            self.run_pass(LOCAL)
        self.assertEqual(self.fw.call_args.args, (self.port, LOCAL))
        self.drop.assert_not_called()

    def test_taken_and_the_program_restarted(self):
        """…а программа перезапустилась и прежнего порта больше не слушает: открывать его правилом не для кого."""
        self.run_pass()
        self.conf(self.port + 10)
        with tcp(self.port + 10):
            self.run_pass()
            self.box.call(self.box.srv.set_listeners, [])
            self.run_pass()
            self.assertEqual(self.drop.call_count, 1)

    def test_taken_settings_still_arrive(self):
        """Пока новый порт занят, программа пускает людей на прежнем: настройки, которые до неё не дошли, перечитываются."""
        self.run_pass()
        self.conf(self.port + 10)
        with tcp(self.port + 10):
            self.run_pass()
            cfg = ts.users_cfg({})
            si.write_config(self.box.conf, cfg)
            si.write_config(os.path.join(self.d, "run", socksbox.INPUT_CONF), cfg)
            self.run_pass()
            self.assertEqual(self.box.call(lambda: len(self.box.srv.users)), 0)


class EngineNamesTest(unittest.TestCase):
    """Движок собран из частей (engine/*.py), а self у них один: имя, которое заводят две части, — одна ячейка на двоих. Запасные
    порты однажды заняли `_socks_res` проверки выходов SOCKS5 — и ни один такой выход не поднимался (нашёл стенд)."""

    def test_one_name_one_part(self):
        at = {}
        d = os.path.join(os.path.dirname(HERE), "app", "engine")
        for n in sorted(os.listdir(d)):
            if not n.endswith(".py"):
                continue
            with open(os.path.join(d, n), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for x in ast.walk(tree):
                ts_ = x.targets if isinstance(x, ast.Assign) else [x.target] if isinstance(x, (ast.AnnAssign, ast.AugAssign)) else []
                for t in ts_:
                    for y in ast.walk(t):
                        if isinstance(y, ast.Attribute) and isinstance(y.value, ast.Name) and y.value.id == "self" and \
                                isinstance(y.ctx, ast.Store):
                            at.setdefault(y.attr, set()).add(n)
        shared = {k: sorted(v - {"__init__.py"}) for k, v in at.items() if len(v - {"__init__.py"}) > 1}
        self.assertEqual(shared, {"kernel_fallback": ["server.py", "tunnels.py"], "server_engine": ["server.py", "tunnels.py"]})
        # заведено в __init__.py с типом и наполняется другой частью — тоже её
        self.assertNotIn("server.py", at["_socks_res"])


class AvoidTest(unittest.TestCase):
    """Что запасные порты обходят в настоящем проходе."""

    def test_the_whole_way(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, socksbox.CONF_NAME), "w") as f:
            f.write(cb.SCONF)
        self.addCleanup(mock.patch.stopall)
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(config, "SOCKS_HOST_DIR", d), mock.patch.object(socksbox, "udp_free", return_value=True),
                  mock.patch.object(wginput, "target_subnet", return_value=None),
                  mock.patch.object(wginput, "read_conf", return_value=mock.Mock(port=4779)),
                  mock.patch.object(system, "awg_held_ports", return_value=[4782]),
                  mock.patch.object(config, "PANEL_PORT", 4784)):
            p.start()
        fw = mock.patch.object(socksbox, "fw_sync", return_value=["x"]).start()
        e, t = tr.eng(), tr.FakeRouter(tr.FakeSrv(own=True))
        e._socks_prog_udp = {4777, 4779}                    # и тот, что программа держит сейчас
        with mock.patch.object(socksbox, "ensure", return_value=(mock.Mock(key="k", hd=d), NET, [])):
            e._sync_socks_input(t, tr.st(socks={"on": True}))
        self.assertEqual(fw.call_args.kwargs["udp"], (4778, 4780, 4781, 4783, 4785))
        self.assertEqual(fw.call_args.kwargs["old_udp"], (4779,))


_FW = {}


def setUpModule():
    """Настоящий файрвол машины тестов не трогать: команды хоста — подделкой (как в test_v127_ch5b)."""
    _FW["_host_native"] = socksbox._host_native
    socksbox._host_native = lambda: (lambda cmd, **kw: tr.cp())


def tearDownModule():
    socksbox._host_native = _FW.pop("_host_native")


if __name__ == "__main__":
    unittest.main()
