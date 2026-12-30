"""1.27.0, этап 3.1, часть 3г — выходы SOCKS5 у людей: откат ниже 1.27.0 в режиме хоста убирает их дорогу, «здесь есть что-то от 1.27.0»
видит её одну, посредник правил по доменам после падения поднимается сразу. Настоящее ядро — в своей сети (`unshare -n`, только root):
LeftRoadTest запускает этот же файл. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31h"""
import contextlib
import io
import json
import os
import re
import shutil
import signal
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

from app import config, ctflush, leave, nftgen, routernet, socksbox, system, wginput  # noqa: E402
from app.engine import Engine, sni, sox  # noqa: E402

import sox_net  # noqa: E402
import test_v127_s31f as f31  # noqa: E402

INNER = os.environ.get("AWGR_S31H_INNER") == "1"
with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as _f:
    SH = _f.read()


def sh_fn(name):
    a = SH.index("\n" + name + "() {") + 1
    return SH[a:SH.index("\n}\n", a) + 3]


# ============================================================================================ откат: панель
class LeaveHostTest(f31.UnitCase):
    """sox.leave_host: разрешение в INPUT, «к подсетям клиентов» и «всё — этот сервер» — прочь; ip rule выходов и «некуда» — на месте."""

    def host(self, rules):
        t = f31.FakeT("host", "host:awg0")
        real = t.ns

        def ns(cmd, input=None, **kw):  # noqa: A002
            r = real(cmd, input, **kw)
            if cmd[-2:] == ["rule", "show"]:
                r.stdout = rules if isinstance(rules, str) else json.dumps([x if isinstance(x, dict) else {"priority": x} for x in rules])
            return r
        t.ns = t.native = ns
        return t

    def batch(self, t):
        return [x for c, i in t.log if "-batch" in c for x in (i or "").split("\n") if x]

    def test_what_goes_and_what_stays(self):
        near = [{"priority": 19990, "src": "all", "dst": f"10.8.{i}.0", "dstlen": 24, "table": "main"} for i in (1, 2)]
        t = self.host([0, 19989, 19990, *near, 20000, 20001, 20007, 20200, 20201, 20301, 32766])      # 19990 без «to» — чужое (Щ3.04)
        sox.leave_host(t)
        self.assertEqual(self.batch(t), [f"rule del priority 19990 to 10.8.{i}.0/24 lookup main" for i in (1, 2)] +
                         [f"route del local default dev lo table {n}" for n in (2001, 2007, 2200)])
        cmd = next(c for c, _ in t.log if c[0] == "sh")[-1]
        for i in ("awg0", config.WG_IFACE, config.SOCKS_IFACE):             # и у протокола, который уже выключили
            self.assertIn(f"iptables -D INPUT -i {i} -m mark --mark 0x2000/0xffffff00", cmd)
        self.assertNotIn("-I INPUT", cmd)

    def test_nothing_there(self):
        for rules in ([0, 32766], "", "{oops"):                             # и когда ip ничего не сказал
            t = self.host(rules)
            sox.leave_host(t)
            self.assertEqual(self.batch(t), [])


class RollbackTest(unittest.TestCase):
    """app.leave зовёт её при откате в режиме хоста — и там, где от 1.27.0 больше ничего нет; переход режима и контейнер — нет."""

    def run_main(self, argv, mode, **kw):
        h = signal.getsignal(signal.SIGHUP)
        self.addCleanup(signal.signal, signal.SIGHUP, h)
        out = io.StringIO()
        with mock.patch.object(config, "AWG_MODE", mode), mock.patch.object(wginput, "host_present", return_value=False), \
                mock.patch.object(leave, "dns_moved"), mock.patch.object(routernet, "present", return_value=False), \
                mock.patch.object(system, "awg_off_load", return_value={}), mock.patch.object(socksbox, "host_down", return_value=[]), \
                mock.patch.object(sox, "leave_host", **kw) as lh, contextlib.redirect_stdout(out):
            rc = leave.main(argv)
        return rc, lh, out.getvalue()

    def test_called(self):
        rc, lh, _ = self.run_main([], "host")
        self.assertEqual((rc, lh.call_count), (0, 1))
        self.assertIsInstance(lh.call_args.args[0], system.HostTarget)
        self.assertEqual(lh.call_args.args[0].iface, config.AWG_IFACE or "awg0")

    def test_not_for_others(self):
        for argv, mode in (([], "container"), (["--free"], "host")):
            self.assertEqual(self.run_main(argv, mode)[1].call_count, 0, (argv, mode))

    def test_its_failure_is_said_and_the_rollback_goes_on(self):
        rc, _, out = self.run_main([], "host", side_effect=OSError("no ip"))
        self.assertEqual(rc, 0)
        self.assertIn("Could not take the rules of SOCKS5 exits off the host: no ip", out)


# ============================================================================================ откат: установщик
@unittest.skipUnless(shutil.which("bash"), "needs bash")
class InstallerTest(unittest.TestCase):
    """Поддельные ip и iptables с памятью: что добавлено — видно, что убрано — нет."""

    IP = r'''#!/bin/bash
echo "ip $*" >>"$LOG"
case "$1 $2" in
  "rule show") cat "$ST/rules" ;;
  "rule del") grep -q "^$4:" "$ST/rules" || exit 2; to=""; [ "${5:-}" = to ] && to=" to $6 lookup main"      # priority N to NET lookup main
              awk -v p="$4:" -v t="$to" '!d && $1 == p && (t == "" || index($0, t)) {d = 1; next} {print}' "$ST/rules" >"$ST/r2"; mv "$ST/r2" "$ST/rules" ;;
esac
'''
    IPT = r'''#!/bin/bash
echo "iptables $*" >>"$LOG"
op=$1; shift; r="$*"; n=$(grep -nxF -- "$r" "$ST/input" | head -1 | cut -d: -f1)
case "$op" in -C) [ -n "$n" ] ;; -D) [ -n "$n" ] && sed -i "${n}d" "$ST/input" ;; *) exit 2 ;; esac
'''

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        os.mkdir(os.path.join(self.d, "data"))
        self.log = os.path.join(self.d, "log")
        for name, text in (("ip", self.IP), ("iptables", self.IPT),
                           ("docker", '#!/bin/bash\necho "docker $*" >>"$LOG"\ncase "$*" in *inspect*) exit 1 ;; esac\n')):
            p = os.path.join(self.d, name)
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, 0o755)
        self.put("rules", "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n")
        self.put("input", "")

    def put(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def get(self, name):
        with open(os.path.join(self.d, name)) as f:
            return f.read()

    def sh(self, body):
        self.put("log", "")
        return subprocess.run(["bash", "-uo", "pipefail", "-c", body], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                              env={"PATH": f"{self.d}:/usr/bin:/bin", "LOG": self.log, "ST": self.d, "WG_UNIT_FILE": self.d + "/none.service"})

    ROAD = ("0:\tfrom all lookup local\n19990:\tfrom all to 10.8.1.0/24 lookup main\n19990:\tfrom all to 10.8.2.0/24 lookup main\n"
            "20001:\tfrom all fwmark 0x2001 lookup 2001\n20012:\tfrom all fwmark 0x200c lookup 2012 \n20301:\tfrom all fwmark 0x2101 lookup 2301\n"
            "32766:\tfrom all lookup main\n")

    def has(self, arg=""):
        return "rc=0" in self.sh(sh_fn("link_mine") + sh_fn("has_1270") + f'has_1270 "{self.d}" {arg}; echo "rc=$?"\n').stdout

    def test_seen_alone(self):
        self.assertFalse(self.has())
        self.put("rules", self.ROAD)
        self.assertTrue(self.has())
        self.assertFalse(self.has("router"))            # режим хоста: не маршрутизатор и не остаток режима контейнера
        self.assertFalse(self.has("container"))
        self.put("rules", "119990:\tfrom all lookup main\n")
        self.assertFalse(self.has())

    def test_rollback_with_nothing_else(self):
        """WireGuard и SOCKS5 выключены, есть выход SOCKS5: откат убирает его дорогу и говорит, что делает."""
        fns = "".join(sh_fn(n) for n in ("docker_up", "start_daemon", "link_mine", "has_1270", "leave_router")) + "old_images() { :; }\n"
        self.put("rules", self.ROAD)
        r = self.sh(fns + f'leave_router "{self.d}" 1.26.0; echo "rc=$?"\n')
        self.assertIn("rc=0", r.stdout, r.stderr)
        self.assertIn("Taking what version 1.26.0 doesn't know off the host", r.stdout)
        self.assertNotIn("WireGuard", r.stdout)
        log = self.get("log")
        self.assertIn("python3 -m app.leave", log)
        self.assertLess(log.index("docker stop"), log.index("python3 -m app.leave"))

    def test_the_shell_takes_it_away(self):
        self.put("rules", self.ROAD)
        rule = "INPUT -i {} -m mark --mark 0x2000/0xffffff00 -m addrtype ! --dst-type LOCAL -j ACCEPT\n"
        other = "INPUT -i awg0 -p udp --dport 53 -j ACCEPT\nINPUT -i awg0 -p tcp --dport 10443 -j ACCEPT\nINPUT -i awgw0 -p tcp --dport 22 -j ACCEPT\n"
        ours = "".join(f"INPUT -i {i} -p {p} -j ACCEPT\n" for i in ("awgw0", "awgs0") for p in ("udp --dport 53", "tcp --dport 53", "tcp --dport 10443"))
        self.put("input", rule.format("awg0") * 2 + other + ours * 2 + rule.format("awgw0") + rule.format("awgs0"))
        for _ in (1, 2):                                # повторно — безвредно
            self.assertEqual(self.sh(sh_fn("exits_down") + "exits_down; echo rc=$?\n").stdout, "rc=0\n")
            self.assertEqual(self.get("input"), other)
            self.assertNotIn("19990", self.get("rules"))
            self.assertIn("20001:", self.get("rules"))      # ip rule выходов остаются: метка без своей таблицы ушла бы по основной
        tables = [ln.split()[-1] for ln in self.get("log").splitlines() if ln.startswith("ip route del local default dev lo table")]
        self.assertEqual(tables, ["2001", "2012", "2301"])

    def test_the_rule_in_the_shell_is_the_panels(self):
        t = f31.FakeT("host", "h")
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]):
            sox.input_rule(t, "add")
        cmd = t.log[0][0][-1]
        spec = "-m mark --mark 0x2000/0xffffff00 -m addrtype ! --dst-type LOCAL -j ACCEPT"
        self.assertIn(f"iptables -I INPUT -i awg0 {spec} &&", cmd)
        self.assertEqual(sh_fn("exits_down").count(f'INPUT -i "$i" {spec}'), 2)
        near = f"near='^{config.RULE_PRIO_CLIENTS}:[[:space:]]+from all to ([0-9][0-9./]*) lookup main[[:space:]]*$'"
        self.assertIn(near, sh_fn("has_1270"))
        self.assertIn(near, sh_fn("exits_down"))

    def test_dns_and_handler_of_the_other_servers(self):
        """DNS на сервере и посредник у WireGuard и SOCKS5: 1.26.0 этих интерфейсов не знает — разрешения в INPUT убирает откат; строки awg0
        остаются (их ведёт и она). Текст — тот же, каким их ставит панель."""
        t, put = f31.FakeT("host", "h"), f31.FakeT("host", "h")
        with mock.patch.object(config, "DRY_RUN", False), \
                mock.patch.object(system, "client_ifaces", lambda t: ["awg0", "awgw0", "awgs0"]):
            sox.leave_host(t)
            e = Engine.__new__(Engine)
            e._input_rule(put, "add")
            e._input_rule(put, "add", [("udp", 53), ("tcp", 53)])
        said = lambda f, op: set(re.findall(rf"iptables -{op} (INPUT [^;|]*--dport [^;|]*ACCEPT)", " ".join(str(c[0]) for c in f.log)))  # noqa: E731
        added = said(put, "I")
        self.assertEqual(len(added), 9)
        self.assertEqual(said(t, "D"), {r for r in added if "-i awg0 " not in r})

    def test_every_way_out(self):
        self.assertIn("\n  exits_down\n", sh_fn("router_down"))
        a = SH.index('-m app.leave --host >"$DIR/data/leave.out"')           # переход режима: панель не смогла — оболочка
        self.assertIn("    exits_down\n", SH[a:SH.index("\nfi\n", a)])


# ============================================================================================ панель ушла: начатые соединения
class ExitsGoneTest(unittest.TestCase):
    """Снятие правил удаляет записи conntrack соединений, шедших через выходы: их NAT решён под путь, которого больше нет."""

    ROWS = [{"src": "10.8.1.2", "dst": "9.9.9.9", "dport": p, "proto": 17, "mark": m, "rdst": "10.8.1.2", "tuple": b"x"}
            for p, m in ((1, 0x2002), (2, 0x2002 | ctflush.QUIC_CT_BIT), (3, 0), (4, 0x2000), (5, 0x2101), (6, 0x20C8))]
    ROWS.append({**ROWS[2], "dport": 7, "rdst": "10.97.0.2"})       # выход AmneziaWG или WireGuard: метки нет, адрес подменён
    CONF = ("[Interface]\nPrivateKey = " + "A" * 43 + "=\nAddress = {}/32\n[Peer]\nPublicKey = " + "B" * 42 + "A=\n"
            "AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n")

    def test_only_connections_of_the_exits(self):
        out, got = io.StringIO(), []

        def ns(cmd, input=None, **kw):  # noqa: A002
            with mock.patch.object(ctflush.socket, "socket"), mock.patch.object(ctflush, "dump", return_value=self.ROWS) as d, \
                    mock.patch.object(ctflush, "delete", side_effect=lambda s, e: got.extend(x["dport"] for x in e) or len(e)), \
                    mock.patch.object(sys, "stdin", io.StringIO(input)), contextlib.redirect_stdout(out):
                ctflush.main()
            self.assertIn("10.8.1.7", d.call_args.args[1])
            self.assertNotIn("10.9.1.7", d.call_args.args[1])
        with mock.patch.object(config, "DRY_RUN", False):
            routernet.flush_exits(mock.Mock(ns=ns), ["10.8.1.0/24", None], range(config.MARK_BASE + 1, config.MARK_BASE + 201),
                                  ["10.97.0.2"])
        self.assertEqual(got, [1, 2, 6, 7])                     # «Напрямую», свой адрес и прочие живут
        self.assertEqual(json.loads(out.getvalue()), {"seen": 7, "deleted": 4})

    def test_by_the_address_of_the_tunnel(self):
        """Выход AmneziaWG и WireGuard без балансировки метки в записи не оставляет: поток UDP после «Вернуть всё напрямую» шёл в
        интернет с адресом туннеля и молчал (стенд части 4)."""
        row = lambda port, rdst, src="10.8.1.2": {"src": src, "dst": "9.9.9.9", "dport": port, "proto": 17, "mark": 0, "rdst": rdst}  # noqa: E731
        rows = [row(1, "10.97.0.2"), row(2, "203.0.113.1"), row(3, "10.8.1.2"), row(4, "10.97.0.3"), row(5, None), row(6, "10.97.0.2", "10.97.0.2")]
        self.assertEqual([e["dport"] for e in ctflush.through(rows, [0x2001], ["10.97.0.2", "10.97.0.3"])], [1, 4])
        jobs = []
        with mock.patch.object(config, "DRY_RUN", False):
            routernet.flush_exits(mock.Mock(ns=lambda cmd, input=None, **kw: jobs.append(json.loads(input))), ["10.8.1.0/24"], [1],  # noqa: A002
                                  ["10.97.0.2"])
        self.assertEqual(jobs, [{"subnets": ["10.8.1.0/24"], "marks": [1], "nat": ["10.97.0.2"]}])

    def test_addresses_of_every_tunnel(self):
        ups = [{"id": "a", "num": 1, "config": self.CONF.format("10.97.0.2"), "enabled": True}, {"id": "b", "num": 2, "config": self.CONF.format("10.97.0.3"), "enabled": False},
               {"id": "c", "config": "socks5://192.0.2.7:1080", "enabled": True}, {"id": "d", "config": "broken", "enabled": True}]
        e = Engine.__new__(Engine)
        e._parsed, e.store = {}, mock.Mock(snapshot=lambda: {"upstreams": ups})
        self.assertEqual(e._tunnel_ips(), [(1, "10.97.0.2"), (2, "10.97.0.3")])

    def test_never_stops_the_teardown(self):
        t = mock.Mock()
        t.ns.side_effect = subprocess.TimeoutExpired("x", 3)
        with mock.patch.object(config, "DRY_RUN", False), self.assertLogs("awgr", "WARNING"):
            routernet.flush_exits(t, ["10.8.1.0/24"], [1], timeout=3)
        self.assertEqual(t.ns.call_args.kwargs["timeout"], 3)
        t.ns.reset_mock()
        with mock.patch.object(config, "DRY_RUN", False):
            routernet.flush_exits(t, [None], [1])
        t.ns.assert_not_called()                                # подсетей нет — не «все отправители»

    def test_after_the_rules(self):
        """teardown: сначала уходят ip rule выходов, потом записи, — раньше новый пакет завёл бы прежнюю запись снова."""
        import test_v127_away as ta
        import test_v127_router as tr
        calls, rules = [], json.dumps([{"priority": p} for p in (0, 19990, 20001, 20200, 32766)])

        def ns(cmd, **kw):
            calls.append(" ".join(cmd[:5]))
            return mock.Mock(returncode=0, stdout=rules if cmd[-2:] == ["rule", "show"] else "[]", stderr="")
        with mock.patch.object(config, "DRY_RUN", True), \
                mock.patch.object(routernet, "flush_exits", side_effect=lambda *a, **kw: calls.append("flush")) as f:
            t = tr.FakeRouter(tr.FakeSrv())
            t.ns, d = ns, tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d)
            t.host_path = lambda p: d + p
            t.wg_net = "10.8.2.0/24"
            e = ta.StopTest.bare(self, t)
            e._parsed, e.store = {}, mock.Mock(snapshot=lambda: {"upstreams": [{"id": "a", "num": 1, "config": self.CONF.format("10.97.0.2")}]})
            e.teardown()
        self.assertEqual(calls.count("flush"), 1)
        self.assertGreater(calls.index("flush"), max(i for i, c in enumerate(calls) if c.startswith("ip rule del")))
        (who, nets, marks, nat), kw = f.call_args
        self.assertEqual((who, nets, nat, kw), (t, ["10.8.1.0/24", "10.8.2.0/24"], ["10.97.0.2"], {"timeout": 3}))      # срок — из 10 с Docker
        self.assertEqual((min(marks), max(marks)), (0x2001, 0x20C8))


class TablesGoneTest(unittest.TestCase):
    """Контейнер AmneziaWG, поставленный не панелью, после 1.26.0: вместе с ip rule выходов и адресов уходят и их таблицы."""

    def test_flushed_with_the_rules(self):
        import test_v127_router as tr
        calls, prios = [], (0, 19989, 19990, 20001, 20200, 20201, 20301, 32766)

        def ns(cmd, **kw):
            calls.append(" ".join(cmd))
            return mock.Mock(returncode=0, stdout=json.dumps([{"priority": p} for p in prios]) if cmd[-2:] == ["rule", "show"] else "[]")
        srv = tr.FakeSrv()
        srv.ns = ns
        routernet.clean_input(srv)
        self.assertEqual([c.split()[-1] for c in calls if c.startswith("ip route flush")],
                         [str(config.TABLE_BASE + 1), str(config.TABLE_BASE + 200), str(config.ADDR_TABLE_BASE + 1)])


# ============================================================================================ сборка и круг обновления
class RoundTest(unittest.TestCase):
    """hev ушёл из образа целиком, а круг E2E (релиз → код → назад → вперёд → удаление) ходит через выход SOCKS5."""

    def read(self, *p):
        with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
            return f.read()

    def test_no_hev(self):
        for p in (("Dockerfile",), ("app", "socks.py"), ("tools", "upstream.py"), ("README.md",), ("README.ru.md",), ("README.zh.md",),
                  ("README.fa.md",), ("docs", "ARCHITECTURE.md"), (".github", "workflows", "upstream.yml")):
            text = self.read(*p)
            if p[0].startswith("README"):
                # одно место — программы самих клиентов у прокси SOCKS5: какой режим UDP в них выбрать (этап 5.2)
                self.assertEqual(text.count("`hev-socks5-tunnel`"), 1, p)
                text = text.replace("`hev-socks5-tunnel`", "")
            self.assertNotRegex(text, r"(?i)(?<![a-z])hev(?![a-z])", p)

    def test_the_round_goes_through_an_exit(self):
        up = self.read("tests", "e2e", "upgrade.sh")
        check = up[up.index("vpn_check() {"):up.index("\n}\n", up.index("vpn_check() {"))]
        self.assertIn('exit_check "$1"', check)                 # после каждого шага круга — и через выход
        left = up[up.index("ours_left() {"):up.index("\n}\n", up.index("ours_left() {"))]
        self.assertIn(f"grep '^{config.RULE_PRIO_CLIENTS}:'", left)
        self.assertIn(f"--mark {config.MARK_BASE:#x}/{nftgen.EXIT_MASK:#010x}", left)


# ============================================================================================ посредник после падения
class HandlerBackTest(unittest.TestCase):
    """Посредник проработал SNI_LIVED и упал — поднять в том же проходе; упал раньше или так и не начал — пауза."""

    def setUp(self):
        self.now, self.popen = 1000.0, mock.Mock(side_effect=self.start)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.beat = os.path.join(self.dir, "beat")
        e = self.e = f31.engine(f31.FakeT())
        e.event, e.sni, e._sni_retry, e._sni_shared_devs = mock.Mock(), None, 0.0, set()
        pol = {"rules": [], "default": "direct", "domain": [(["l1"], "direct")]}
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(sni, "clock", lambda: self.now),
                  mock.patch("app.engine.common.clock", lambda: self.now), mock.patch.object(sni.time, "sleep", lambda s: None),
                  mock.patch.object(sni.subprocess, "Popen", self.popen), mock.patch.object(e, "_policies", return_value=(pol, {})),
                  mock.patch.object(e, "listen_addrs", return_value=[("awg", "10.8.1.1", "10.8.1.0/24")]),
                  mock.patch.object(e, "client_subnets", return_value=["10.8.1.0/24"]), mock.patch.object(e, "proto_nets", return_value={}),
                  mock.patch.object(e, "_input_rule"), mock.patch.object(sni, "SNI_BEAT", self.beat),
                  mock.patch.object(sni, "SNI_CONF", os.path.join(self.dir, "conf")), mock.patch.object(sni, "LOG_DIR", self.dir)):
            p.start()
            self.addCleanup(p.stop)

    def start(self, *a, **kw):
        self.proc = mock.Mock(pid=77, returncode=None)
        self.proc.poll.side_effect = lambda p=self.proc: p.returncode
        return self.proc

    def work(self, secs, beat=True):
        """Запустить, проработать secs, упасть, следующий проход → сколько раз запускали."""
        self.popen.reset_mock()
        self.e.sni, self.e._sni_retry = None, 0.0
        self.assertEqual(self.e._sync_sni(self.e.target, f31.state([])), config.SNI_PROXY_PORT)
        if beat:
            with open(self.beat, "w"):
                pass
        self.now += secs
        self.proc.returncode = -9
        got = self.e._sync_sni(self.e.target, f31.state([]))
        self.assertEqual(got is None, self.popen.call_count == 1)
        return self.popen.call_count

    def test_had_been_working(self):
        self.assertEqual(self.work(sni.SNI_LIVED), 2)
        self.assertFalse(self.e._sni_wait)

    def test_falls_again_and_again(self):
        self.assertEqual(self.work(sni.SNI_LIVED - 1), 1)
        self.now += sni.SNI_PAUSE - sni.SNI_LIVED
        self.assertIsNone(self.e._sync_sni(self.e.target, f31.state([])))
        self.now += 2
        self.assertEqual(self.e._sync_sni(self.e.target, f31.state([])), config.SNI_PROXY_PORT)

    def test_never_began(self):
        self.assertEqual(self.work(30, beat=False), 1)
        self.assertTrue(self.e._sni_wait)                       # 80 и 443 таких клиентов — в блок


# ============================================================================================ настоящее ядро
def real_case():
    """Класс с настоящей дорогой — функцией, чтобы прямой прогон модуля его не находил."""
    road = f31.real_cases()[0].__mro__[1]

    class LeftRoad(road):
        def test_rollback(self):
            """Откат: панель остановлена (программы нет, правила nftables стоят), sox.leave_host — выход закрыт, но не «этим сервером»;
            прежняя панель ставит свой туннель — и пакет с меткой выхода идёт в него."""
            st = f31.state([f31.up(port=self.proxy.port)])
            self.ready(st)
            self.says(self.dial())
            self.e._stop_sox()
            t = self.e.target
            with mock.patch.object(sox, "input_rule") as ir:
                sox.leave_host(t)
                sox.leave_host(t)                       # повторно — безвредно
            self.assertEqual(ir.call_args.args, (t, "del"))
            prios = [r["priority"] for r in sox_net.rules()]
            self.assertNotIn(config.RULE_PRIO_CLIENTS, prios)
            self.assertIn(config.RULE_PRIO_BASE + 1, prios)
            self.assertEqual(self.routes(config.TABLE_BASE + 1), [(7, 4096)])          # только «некуда»
            with self.assertRaises(OSError):
                self.dial(timeout=1)
            # без правил c_socks (их ставит уже прежняя панель) пакет с меткой выхода не достаётся программам самого сервера
            subprocess.run(["nft", "-f", "-"], check=True, text=True, input="table ip awgr\ndelete table ip awgr\ntable ip awgr {\nchain c {\n"
                           f"type filter hook prerouting priority mangle + 10;\niifname awg0 meta mark set {nftgen.mark_for(1):#x}\n}}\n}}\n")
            own = self.serve("SERVER", ("0.0.0.0", 443))
            with self.assertRaises(OSError):
                self.dial(timeout=1)
            own.close()
            sox_net.batch(f"route replace default dev wan0 table {config.TABLE_BASE + 1}")      # «туннель» прежней панели
            self.assertEqual(self.says(self.dial()), b"DIRECT hi")
            self.assertEqual(self.routes(config.TABLE_BASE + 1), [(1, 0), (7, 4096)])

        @staticmethod
        def routes(table):
            """Маршруты таблицы: [(вид, метрика)]."""
            import struct
            out = []
            for b in sox_net.ask(26, sox_net.DUMP, struct.pack("BBBBBBBBI", 2, *[0] * 8)):
                at, i = {}, 12
                while i + 4 <= len(b):
                    n, k = struct.unpack("HH", b[i:i + 4])
                    at[k] = b[i + 4:i + n]
                    i += (n + 3) & ~3
                if b[0] == 2 and struct.unpack("I", at.get(15, b"\0" * 4))[0] == table:
                    out.append((b[7], struct.unpack("I", at.get(6, b"\0" * 4))[0]))
            return sorted(out)
    return LeftRoad


if INNER:
    LeftRoad = real_case()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class LeftRoadTest(unittest.TestCase):
    test_rollback = f31._in_a_network_of_its_own("LeftRoad", "test_rollback", module="tests.test_v127_s31h", env="AWGR_S31H_INNER")


if __name__ == "__main__":
    unittest.main()
