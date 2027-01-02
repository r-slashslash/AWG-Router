"""1.27.0, этап 2.4, часть 3б: вход SOCKS5 в режиме контейнера — сторона панели (app/socksbox.py), запуск в контейнере
(app/socksstart.py), страж (routernet.socks_guard_ruleset), проход движка (_sync_socks_input, _guard_socks,
_sync_socks_port) и маршрутизатор, который знает его подсеть и пользователей. Это защиты открытого порта: по умолчанию
выключен, без стража программа не запускается и порт не получает, пароли в контейнер не попадают, трафик пользователей —
только в маршрутизатор. Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне
репозитория)."""
import contextlib
import json
import os
import shutil
import socket
import stat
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

from app import awgserver, config, protos, routernet, socksbox, socksinput, socksstart, system, users  # noqa: E402
from app.engine import common as engine_common  # noqa: E402
from app.store import Store  # noqa: E402

import test_v127_router as tr  # noqa: E402

LAY = tr.LAY
NET = "10.8.3.0/24"
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"


def st(**kw):
    return tr.st(**kw)


def slurp(path):
    with open(path) as f:
        return f.read()


def write_conf(d, text=SCONF):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, socksbox.CONF_NAME), "w") as f:
        f.write(text)


def with_users(*rows):
    sc = awgserver.parse(SCONF)
    for login, pw, ip, on in rows:
        p = awgserver.Peer(socksbox.new_id({x.public_key for x in sc.peers}), "", f"{ip}/32", enabled=on)
        p.extra = [("Login", login), ("Password", pw)]
        sc.peers.append(p)
    return sc


# ======================================================================================== протокол (С31, Р26)
class ProtocolTest(unittest.TestCase):
    def test_off_by_default(self):
        """Без записи — выключен (обновление не открывает порт прокси); испорченное значение — тоже выключен."""
        self.assertIs(protos.is_on({"settings": {}}, "socks"), False)
        self.assertIs(protos.is_on({"settings": {"socks": {"on": "yes"}}}, "socks"), False)
        self.assertIs(protos.is_on({"settings": {"socks": {"on": True}}}, "socks"), True)
        self.assertIs(protos.is_on({"settings": {}}, "wg"), True)          # WireGuard — как был
        self.assertIs(protos.is_on({"settings": {}}, "awg"), True)

    def test_no_c10_copy(self):
        """С10 — только WireGuard: SOCKS5 не наследует ограничение скорости и «видят контейнеры» AmneziaWG."""
        s = {"settings": {"shaping": {"down": 100.0}, "docker_visible": True, "client_host": "vpn.example.com"}}
        Store.wg_settings_once(s)
        self.assertNotIn("socks", s["settings"])
        self.assertEqual(s["settings"]["wg"]["shaping"], {"down": 100.0})

    def test_state_unchanged_for_those_without_it(self):
        """Адрес в конфигах (split_hosts) — только протоколам с конфигами: у тех, кто SOCKS5 не включал, состояние то же."""
        s = {"settings": {"public_host": "203.0.113.5"}}
        Store.split_hosts(s)
        self.assertNotIn("socks", s["settings"])
        self.assertEqual(s["settings"]["wg"]["client_host"], "203.0.113.5")

    def test_server_tab_lists_every_protocol(self):
        # до части 4б этапа 2.4 SOCKS5 на «Сервере» не было (protos.ON_TAB); с ней у него свой набор полей (Р26) — кнопки всех
        self.assertIn("socks", protos.PROTOS)
        self.assertFalse(hasattr(protos, "ON_TAB"))
        self.assertIn('"protos": list(protos.PROTOS)', slurp(os.path.join(ROOT, "app", "users.py")))

    def test_layout_has_its_own_address(self):
        vals = [LAY[k] for k in ("gateway", "router", "awg", "wg", "socks", "ready")]
        self.assertEqual(len(set(vals)), len(vals))
        self.assertEqual(LAY["socks"], "10.255.255.245")


# ======================================================================================== страж (С26)
class GuardTextTest(unittest.TestCase):
    def test_users_only_into_the_link_to_the_ready_address(self):
        g = routernet.socks_guard_ruleset(LAY, NET, link="eth9")
        out = [x.strip() for x in g.split("chain g_out")[1].split("}")[0].splitlines()[2:] if x.strip()]
        self.assertEqual(out, ["meta nfproto ipv6 drop", f"ip daddr {NET} drop",
                               f'ip saddr {NET} oifname "eth9" rt ip nexthop {LAY["ready"]} accept',
                               "drop"])                              # всё остальное из входа — нет
        inp = g.split("chain g_in")[1].split("}")[0]
        self.assertIn(f'iifname "eth9" ip daddr {NET} ct state established,related accept', inp)
        self.assertEqual(inp.strip().splitlines()[-1].strip(), "drop")
        self.assertNotIn("g_dns", g)

    def test_dns_to_the_router(self):
        g = routernet.socks_guard_ruleset(LAY, NET, LAY["router"])
        self.assertIn(f"ip saddr {NET} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {LAY['router']}:53", g)
        self.assertIn("type nat hook output", g)

    def test_header_for_the_start(self):
        h = socksstart.header(routernet.socks_guard_ruleset(LAY, NET))
        self.assertEqual((h["input"], h["ready"], h["subnet"], h["table"]), (LAY["socks"], LAY["ready"], NET, "7000"))

    def test_closed_is_the_same_in_the_container(self):
        self.assertEqual(socksstart.CLOSED, routernet.socks_closed_ruleset())

    def test_routes(self):
        r = routernet.socks_guard_routes(LAY, NET, "eth9")
        self.assertIn(f"route replace local {NET} dev lo table local", r)
        self.assertIn(f"route replace default via {LAY['ready']} dev eth9 onlink table 7000", r)
        self.assertEqual(r[-1], f"rule add pref 7000 from {NET} lookup 7000")
        self.assertEqual(socksstart.routes(socksstart.header(routernet.socks_guard_ruleset(LAY, NET)), "eth9"), r)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "nft -c только от root")
    def test_kernel_accepts(self):
        for text in (routernet.socks_guard_ruleset(LAY, NET, LAY["router"], link="eth9"),
                     routernet.socks_closed_ruleset()):
            p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)


# ======================================================================================== запуск в контейнере
FAKE = r"""#!/bin/sh
echo "$(basename "$0") $*" >>"$LOG"
if [ "$(basename "$0")" = nft ]; then
  cat >"$LOG.last"; cat "$LOG.last" >>"$LOG"; echo >>"$LOG"
  [ -n "$NFT_FAIL" ] && exit 1
  [ -n "$NFT_FAIL_REAL" ] && grep -q nexthop "$LOG.last" && exit 1
  exit 0
fi
if [ "$1" = -j ]; then printf '%s' "$ADDRS"; exit 0; fi
cat >>"$LOG"; echo >>"$LOG"
"""


class StartTest(unittest.TestCase):
    """socksstart: страж раньше программы; без файла стража программа не запускается."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        for n in ("nft", "ip"):
            with open(os.path.join(self.bin, n), "w") as f:
                f.write(FAKE)
            os.chmod(os.path.join(self.bin, n), 0o755)
        self.log = os.path.join(self.d, "log")
        self.run_dir = os.path.join(self.d, "run")
        os.makedirs(self.run_dir)
        env = {"PATH": f"{self.bin}:{os.environ.get('PATH', '')}", "LOG": self.log, "ADDRS": "[]",
               "NFT_FAIL": "", "NFT_FAIL_REAL": ""}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)

    def guard(self):
        with open(os.path.join(self.run_dir, socksstart.GUARD), "w") as f:
            f.write(routernet.socks_guard_ruleset(LAY, NET))

    def logged(self):
        try:
            with open(self.log) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def test_no_guard_file(self):
        self.assertEqual(socksstart.setup(self.run_dir), "none")
        self.assertIn("table inet awgr_sguard", self.logged())      # закрытый — на всякий случай

    def test_no_link_closed_but_started(self):
        self.guard()
        self.assertEqual(socksstart.setup(self.run_dir), "closed")
        log = self.logged()
        self.assertIn("\t\tdrop\n\t}", log)
        self.assertNotIn("nexthop", log)
        self.assertIn(f"route replace local {NET} dev lo table local", log)
        self.assertNotIn("from 10.8.3.0/24 lookup", log)             # дороги нет

    def test_with_link(self):
        self.guard()
        os.environ["ADDRS"] = tr.addr_json("eth7", LAY["socks"])
        self.assertEqual(socksstart.setup(self.run_dir), "guarded")
        log = self.logged()
        self.assertIn('oifname "eth7" rt ip nexthop', log)
        self.assertNotIn(routernet.LINK_TOKEN, log)
        self.assertIn(f"rule add pref 7000 from {NET} lookup 7000", log)

    def test_real_guard_refused(self):
        """Связь есть, а настоящий страж ядро не взяло: закрытый, и дороги из входа нет (Я13б.15)."""
        self.guard()
        os.environ["ADDRS"], os.environ["NFT_FAIL_REAL"] = tr.addr_json("eth7", LAY["socks"]), "1"
        self.assertEqual(socksstart.setup(self.run_dir), "closed")
        with open(self.log + ".last") as f:
            self.assertEqual(f.read(), socksstart.CLOSED)                 # последним встал закрытый
        self.assertNotIn(f"from {NET} lookup", self.logged())

    def test_nft_broken(self):
        self.guard()
        os.environ["NFT_FAIL"] = "1"
        self.assertEqual(socksstart.setup(self.run_dir), "broken")
        with open(os.path.join(self.run_dir, "x"), "w"):
            pass
        os.unlink(os.path.join(self.run_dir, socksstart.GUARD))
        self.assertEqual(socksstart.setup(self.run_dir), "none")

    def test_program_only_after_the_guard(self):
        order = []
        for state, started in (("none", False), ("broken", False), ("closed", True), ("guarded", True)):
            order.clear()
            with mock.patch.object(socksstart, "setup", return_value=state), \
                    mock.patch.object(socksstart.time, "sleep", side_effect=lambda s: order.append("wait") or sys.exit(0)), \
                    mock.patch.object(socksstart.signal, "signal"), \
                    mock.patch.object(socksstart, "drop_privileges", side_effect=lambda uid: order.append("drop")), \
                    mock.patch.object(socksstart.os, "execv", side_effect=lambda *a: order.append("exec")):
                with contextlib.suppress(SystemExit):
                    socksstart.main()
            self.assertEqual(order, ["drop", "exec"] if started else ["wait"], state)

    def test_program_not_root(self):
        calls = []
        with mock.patch.object(socksstart.os, "setgroups", side_effect=lambda g: calls.append(("groups", g))), \
                mock.patch.object(socksstart.os, "setgid", side_effect=lambda g: calls.append(("gid", g))), \
                mock.patch.object(socksstart.os, "setuid", side_effect=lambda u: calls.append(("uid", u))), \
                mock.patch.object(socksstart.os, "geteuid", return_value=39180), \
                mock.patch.object(socksstart.os, "getuid", return_value=39180):
            socksstart.drop_privileges(39180)
        self.assertEqual(calls, [("groups", []), ("gid", 39180), ("uid", 39180)])
        with mock.patch.object(socksstart.os, "setgroups"), mock.patch.object(socksstart.os, "setgid"), \
                mock.patch.object(socksstart.os, "setuid"), mock.patch.object(socksstart.os, "geteuid", return_value=0):
            self.assertRaises(OSError, socksstart.drop_privileges, 39180)


# ======================================================================================== файлы входа
class FilesTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        for p in (mock.patch.object(config, "SOCKS_HOST_DIR", self.d), mock.patch.object(config, "HOST_ROOT", "")):
            p.start()
            self.addCleanup(p.stop)

    def test_new_server(self):
        sc = socksbox.new_server(self.d, "10.8.2.0/24", busy=["10.8.1.0/24", "10.8.2.0/24", "10.8.3.0/24"],
                                 avoid=[51820, 4242], used={5000})
        self.assertEqual(str(sc.network.network), "10.8.4.0/24")       # первая свободная после WireGuard
        self.assertEqual(str(sc.network.ip), "10.8.4.1")                # «сервера» — никому
        self.assertTrue(1000 <= sc.port <= 9999)
        self.assertNotIn(sc.port, (51820, 4242, 5000, 1080, 53))
        mode = os.stat(os.path.join(self.d, socksbox.CONF_NAME)).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_port_free_for_tcp_and_udp(self):
        with mock.patch.object(socksbox.random, "choice", side_effect=lambda xs: xs[0]):
            self.assertEqual(socksbox.pick_port(used={1000, 1001}), 1002)
        with mock.patch("app.wginput.udp_ports_in_use", return_value={1000}), \
                mock.patch.object(socksbox, "tcp_ports_in_use", return_value={1001}), \
                mock.patch.object(socksbox.random, "choice", side_effect=lambda xs: xs[0]):
            self.assertEqual(socksbox.pick_port(), 1002)

    def test_users(self):
        sc = with_users(("aaaa1111", "p" * 20, "10.8.3.2", True), ("bbbb2222", "q" * 20, "10.8.3.3", False),
                        ("aaaa1111", "r" * 20, "10.8.3.4", True), ("cccc3333", "s" * 20, "10.9.9.9", True))
        sc.peers.append(awgserver.Peer("X" * 43 + "=", "", "10.8.3.9/32"))       # без логина и пароля
        got = socksbox.users(sc)
        self.assertEqual([(u["login"], u["addr"]) for u in got], [("aaaa1111", "10.8.3.2")])

    def test_add_user(self):
        sc = awgserver.parse(SCONF)
        ids = {socksbox.add_user(sc)[0] for _ in range(5)}
        self.assertEqual(len(ids), 5)
        us = socksbox.users(sc)
        self.assertEqual(len({u["addr"] for u in us}), 5)
        self.assertNotIn("10.8.3.1", {u["addr"] for u in us})
        for u in us:
            self.assertRegex(u["login"], r"\A[a-z0-9]{8}\Z")
            self.assertRegex(u["password"], r"\A[A-Za-z0-9]{20}\Z")
            self.assertRegex(u["id"], r"\A[A-Za-z0-9+/]{43}=\Z")
        self.assertEqual(len({u["login"] for u in us}), 5)
        # файл панели читается назад тем же разбором (логин и пароль — строки пользователя)
        self.assertEqual(socksbox.users(awgserver.parse(sc.render())), us)

    def test_program_settings_no_passwords(self):
        """В контейнер — соль и хеш, не пароль; соль та же, пока пароль тот же (иначе каждая запись обрывала бы всех)."""
        write_conf(self.d, with_users(("aaaa1111", "Secret1234567890abcd", "10.8.3.2", True)).render())
        sc = socksbox.read_conf(self.d)
        cfg = socksbox.program_config(self.d, sc, ["10.255.255.242"])
        self.assertTrue(socksbox.sync_program(self.d, cfg))
        with open(os.path.join(self.d, socksbox.RUN, socksbox.INPUT_CONF)) as f:
            text = f.read()
        self.assertNotIn("Secret1234567890abcd", text)
        self.assertEqual(socksinput.Conf(json.loads(text)).users["aaaa1111"].addr, "10.8.3.2")
        again = socksbox.program_config(self.d, sc, ["10.255.255.242"])
        self.assertEqual(again, cfg)
        self.assertFalse(socksbox.sync_program(self.d, again))          # то же — не переписывать
        mode = os.stat(os.path.join(self.d, socksbox.RUN, socksbox.INPUT_CONF)).st_mode & 0o777
        self.assertEqual(mode, 0o640)

    def test_program_settings_by_fact(self):
        write_conf(self.d)
        cfg = socksbox.program_config(self.d, socksbox.read_conf(self.d), [])
        socksbox.sync_program(self.d, cfg)
        path = os.path.join(self.d, socksbox.RUN, socksbox.INPUT_CONF)
        os.chmod(path, 0o666)
        self.assertTrue(socksbox.sync_program(self.d, cfg))             # права не те — заново
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        with open(path, "w") as f:
            f.write("{")
        self.assertTrue(socksbox.sync_program(self.d, cfg))             # испорчен — заново

    def test_run_folder(self):
        socksbox.ensure_run(self.d)
        self.assertEqual(os.stat(self.d).st_mode & 0o777, 0o700)
        m = os.stat(os.path.join(self.d, socksbox.RUN)).st_mode
        self.assertEqual(m & 0o7777, 0o1770)                            # «липкая»: файлы root программа не подменит
        self.assertTrue(m & stat.S_ISVTX)

    def test_dns(self):
        self.assertEqual(socksbox.dns_for(st(panel_dns=True), LAY), [LAY["router"]])
        s = st(client_dns=["https://dns.google/dns-query", "77.88.8.8", "2001:db8::1", "tls://1.1.1.1", "dns.example",
                           "9.9.9.9"])            # программа понимает только адреса IPv4: имя испортило бы весь её файл
        self.assertEqual(socksbox.dns_for(s, LAY), ["77.88.8.8", "9.9.9.9"])
        self.assertEqual(socksbox.dns_for(st(client_dns=["https://x/dns-query"]), LAY), list(users.DEFAULT_DNS))

    def test_target_subnet(self):
        write_conf(self.d)
        self.assertEqual(socksbox.target_subnet(mock.Mock(kind="router", socks_net=None)), NET)
        self.assertEqual(socksbox.target_subnet(mock.Mock(kind="router", socks_net="10.8.9.0/24")), "10.8.9.0/24")
        self.assertIsNone(socksbox.target_subnet(mock.Mock()))          # демо и подделки


# ======================================================================================== контейнер (С23, С25)
class BodyTest(unittest.TestCase):
    def test_macvlan(self):
        b = socksbox.create_body("/opt/x/awg-server/socks", "awg-router:latest", {**LAY, "driver": "macvlan"})
        hc = b["HostConfig"]
        self.assertNotIn("ExposedPorts", b)                             # порт открывает панель, не Docker (С25)
        self.assertNotIn("PortBindings", hc)
        self.assertEqual(hc["NetworkMode"], config.LINK_NAME)
        self.assertEqual(b["NetworkingConfig"]["EndpointsConfig"][config.LINK_NAME]["IPAMConfig"]["IPv4Address"],
                         LAY["socks"])
        self.assertEqual(hc["CapDrop"], ["ALL"])
        self.assertEqual(sorted(hc["CapAdd"]), ["NET_ADMIN", "SETGID", "SETUID"])
        self.assertEqual(hc["Binds"], [f"/opt/x/awg-server/socks/{socksbox.RUN}:{config.SOCKS_DIR}"])  # не пароли
        self.assertIs(hc["ReadonlyRootfs"], True)
        self.assertEqual(b["Entrypoint"], ["python3", "-m", "app.socksstart"])

    def test_veth(self):
        b = socksbox.create_body("/x", "img", {**LAY, "driver": "veth"})
        self.assertEqual(b["HostConfig"]["NetworkMode"], "none")        # никакой своей дороги наружу
        self.assertNotIn("NetworkingConfig", b)


class EnsureTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.log, self.c = [], None
        self.image = {"Id": "sha256:new"}
        ps = [mock.patch.object(config, "SOCKS_HOST_DIR", self.d), mock.patch.object(config, "HOST_ROOT", ""),
              mock.patch.object(system, "docker_get", side_effect=self.get),
              mock.patch.object(system, "docker_api", side_effect=self.api),
              mock.patch.object(socksbox, "pick_port", return_value=4777)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def get(self, path):
        if path.startswith("/images/"):
            return self.image
        return json.loads(json.dumps(self.c)) if self.c else None

    def api(self, method, path, timeout=10, body=None):
        run = os.path.join(self.d, socksbox.RUN)
        self.log.append((method, path.split("?")[0], sorted(os.listdir(run)) if os.path.isdir(run) else []))
        path = path.split("?")[0] if not path.startswith("/containers/create") else path
        if path.startswith("/containers/create"):
            nm = body["HostConfig"]["NetworkMode"]
            ip = (((body.get("NetworkingConfig") or {}).get("EndpointsConfig") or {}).get(config.LINK_NAME) or {})
            self.c = {"Image": "sha256:new", "State": {"Running": False}, "HostConfig": {"NetworkMode": nm,
                      "RestartPolicy": {"Name": "always"}}, "NetworkSettings": {"Networks": {nm: ip} if ip else {}},
                      "Mounts": [{"Type": "bind", "Destination": config.SOCKS_DIR, "Source": f"{self.d}/run"}]}
        elif path.endswith("/start"):
            self.c["State"] = {"Running": True, "Pid": 77, "StartedAt": "now"}
        elif path.endswith("/update"):
            self.c["HostConfig"]["RestartPolicy"] = body["RestartPolicy"]
        elif path.endswith("/stop"):
            self.c["State"] = {"Running": False}
        elif method == "DELETE":
            self.c = None
        return {}

    def ensure(self, lay=None, after="10.8.2.0/24", **kw):
        return socksbox.ensure(lay or {**LAY, "driver": "macvlan"}, lambda n: routernet.socks_guard_ruleset(LAY, n),
                               lambda sc: socksbox.program_config(self.d, sc, ["9.9.9.9"]), after,
                               busy=["10.8.1.0/24", "10.8.2.0/24"], avoid=[], **kw)

    def test_guard_and_settings_before_the_container(self):
        srv, net, done = self.ensure()
        self.assertEqual(net, "10.8.3.0/24")
        self.assertIn("created", done)
        create = next(x for x in self.log if x[1].startswith("/containers/create"))
        self.assertIn(socksbox.GUARD, create[2])
        self.assertIn(socksbox.INPUT_CONF, create[2])
        self.assertEqual(srv.hd, self.d)
        self.assertEqual(srv.pid, 77)

    def test_waits_for_the_awg_subnet(self):
        self.assertEqual(self.ensure(after=None), (None, None, ["waiting"]))
        self.assertFalse(os.path.exists(os.path.join(self.d, socksbox.CONF_NAME)))

    def test_bad_file_not_overwritten(self):
        write_conf(self.d, "[Interface]\nnonsense\n")
        self.assertRaises(system.SysError, self.ensure)
        with open(os.path.join(self.d, socksbox.CONF_NAME)) as f:
            self.assertEqual(f.read(), "[Interface]\nnonsense\n")

    def test_made_again(self):
        self.ensure()
        self.log.clear()
        self.image = {"Id": "sha256:newer"}                               # обновление: новый образ панели
        self.ensure()
        self.assertEqual([m for m, *_ in self.log][:2], ["DELETE", "POST"])
        self.image = {"Id": "sha256:new"}
        self.c["Image"] = "sha256:new"
        self.log.clear()
        with mock.patch.object(routernet, "ensure_veth", return_value=True) as ev:
            self.ensure(lay={**LAY, "driver": "veth"}, router_pid=21)
        self.assertEqual(self.log[0][0], "DELETE")                        # другой вид связи — заново
        self.assertEqual(self.c["HostConfig"]["NetworkMode"], "none")
        ev.assert_called_once_with({**LAY, "driver": "veth"}, 21, 77, "socks")

    def test_switched_on_again(self):
        self.ensure()
        socksbox.stop()
        self.assertEqual(self.c["HostConfig"]["RestartPolicy"]["Name"], "no")
        _, _, done = self.ensure()
        self.assertIn("autostart", done)
        self.assertEqual(self.c["HostConfig"]["RestartPolicy"]["Name"], "always")

    def test_stop_policy_first(self):
        self.ensure()
        self.log.clear()
        self.assertTrue(socksbox.stop())
        self.assertEqual([p.rsplit("/", 1)[-1] for _, p, _ in self.log], ["update", "stop"])
        self.assertFalse(socksbox.stop())

    def test_remove(self):
        self.ensure()
        done = socksbox.remove()
        self.assertIsNone(self.c)
        self.assertTrue(done)
        self.assertFalse(os.path.exists(socksbox.guard_path(self.d)))
        self.assertTrue(os.path.exists(os.path.join(self.d, socksbox.CONF_NAME)))   # пользователи остаются


class PortTest(unittest.TestCase):
    def test_handed_and_not_kept(self):
        """Порт держит программа, не панель: её смерть его освобождает (следующий проход откроет снова)."""
        got = {}

        def ctl(path, msg, fds=()):
            got["msg"], got["n"] = msg, len(fds)
            got["socks"] = [socket.socket(fileno=os.dup(fd)) for fd in fds]
            return {"ok": True}
        port = tr_free_port()
        with mock.patch.object(socksinput, "control", side_effect=ctl):
            socksbox.hand_port("/x", port)
        self.assertEqual(got["msg"], {"op": "listen"})
        self.assertEqual(got["n"], 2)                                    # TCP и UDP
        for s in got["socks"]:
            s.close()
        with socket.socket() as s:                                       # у панели копий нет — порт свободен
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))

    def test_port_ok(self):
        self.assertTrue(socksbox.port_ok({"tcp": [4777], "udp": [4777]}, 4777))
        self.assertFalse(socksbox.port_ok({"tcp": [4777], "udp": []}, 4777))
        self.assertFalse(socksbox.port_ok({"tcp": [4777, 5000], "udp": [4777]}, 4777))


def tr_free_port() -> int:
    """Порт, свободный и для TCP, и для UDP на всех адресах: hand_port открывает оба на «::». Свободный только для TCP на
    127.0.0.1 бывал занят по UDP чем-то на машине (net-tests 48708601986, задание lint: «Address already in use»)."""
    for _ in range(50):
        with socket.socket() as s:
            s.bind(("0.0.0.0", 0))
            port = s.getsockname()[1]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
    raise RuntimeError("no port free for TCP and UDP")


# ======================================================================================== проход движка
class FakeSocks(system.SocksTarget):
    """Вход SOCKS5: сеть — в память, как у ядра (таблица стража, маршрут local, правило и дорога)."""

    def __init__(self, hd, pid=41, started="x1", link_if="eth3"):
        super().__init__(config.SOCKS_NAME, pid, hd, started)
        self.link_if, self.calls, self.fail_nft = link_if, [], False
        self.tables, self.local, self.rule, self.way = set(), False, False, False
        self.guard = ""                 # что в таблице стража сейчас (Щ4.08)

    def gone(self):
        return False

    def ns(self, cmd, **kw):
        self.calls.append(list(cmd))
        if cmd[:3] == ["ip", "-j", "-4"]:
            return tr.cp(tr.addr_json(self.link_if, LAY["socks"]) if self.link_if else "[]")
        if cmd[:3] == ["nft", "list", "table"]:
            return tr.cp(self.guard, rc=0 if cmd[4] in self.tables else 1)
        if cmd[:2] == ["nft", "-f"]:
            if self.fail_nft:
                raise system.SysError("nft: boom")
            text = kw.get("input") if cmd[2] == "-" else slurp(cmd[2])
            self.calls[-1].append(text)
            self.tables.add(routernet.SOCKS_GUARD_TABLE)
            self.guard = text
        if cmd[:3] == ["ip", "-force", "-batch"]:
            text = slurp(cmd[3])
            self.calls[-1].append(text)
            self.local = self.local or "route replace local" in text
            self.rule = self.rule or "rule add pref 7000" in text
            self.way = self.way or "default via" in text
        if cmd[:4] == ["ip", "-j", "route", "show"] and cmd[5] == "local":
            return tr.cp(json.dumps([{"type": "local", "dst": NET, "dev": "lo"}] if self.local else []))
        if cmd[:4] == ["ip", "-j", "rule", "show"]:
            return tr.cp(json.dumps([{"priority": 7000, "src": "10.8.3.0", "srclen": 24, "table": "7000"}]
                                    if self.rule else []))
        if cmd[:4] == ["ip", "-j", "route", "show"]:
            return tr.cp(json.dumps([{"dst": "default", "gateway": LAY["ready"], "dev": self.link_if}]
                                    if self.way else []))
        return tr.cp()


class PassTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        # файрвол порта (часть 4) — подделкой: настоящий nsenter в хост от root поменял бы файрвол самой машины тестов
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "SOCKS_HOST_DIR", self.d),
                  mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(socksbox, "fw_sync", return_value=[]), mock.patch.object(socksbox, "fw_nft_ok", return_value=True),
                  mock.patch.object(socksbox, "fw_drop", return_value=[])):
            p.start()
            self.addCleanup(p.stop)
        self.t, self.e = tr.FakeRouter(tr.FakeSrv(own=True)), tr.eng()

    def test_off_by_default_stops_and_makes_nothing(self):
        with mock.patch.object(socksbox, "ensure") as en, mock.patch.object(socksbox, "stop", return_value=True) as sp:
            self.e._sync_socks_input(self.t, st())
        en.assert_not_called()
        sp.assert_called_once()
        self.assertIsNone(self.t.socks)
        self.assertIsNone(self.t.socks_net)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_off"])

    def test_on(self):
        srv = FakeSocks(self.d)
        with mock.patch.object(socksbox, "ensure", return_value=(srv, NET, ["made", "conf"])) as en, \
                mock.patch.object(socksbox, "control") as ctl, \
                mock.patch("app.wginput.target_subnet", return_value="10.8.2.0/24"), \
                mock.patch.object(system, "docker_nets", return_value=([], [])), \
                mock.patch("app.wginput.host_nets", return_value=[]):
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
            busy = en.call_args.kwargs["busy"]()
        self.assertIs(self.t.socks, srv)
        self.assertEqual(self.t.socks_net, NET)
        self.assertIsInstance(self.t.socks_files, system.SocksFiles)
        self.assertEqual(en.call_args.args[3], "10.8.2.0/24")           # после WireGuard
        self.assertIn("10.8.1.0/24", busy)
        self.assertIn(LAY["subnet"], busy)
        ctl.assert_not_called()                                          # только что запущен — прочтёт файл сам
        self.assertIn((NET, LAY["socks"]), system.input_nets(self.t))
        self.assertIn(("socks", "net", NET), system.client_groups(self.t))
        self.assertIs(system.server_of(self.t, "socks"), srv)

    def test_new_users_reloaded(self):
        srv = FakeSocks(self.d)
        with mock.patch.object(socksbox, "ensure", return_value=(srv, NET, ["conf"])), \
                mock.patch.object(socksbox, "control") as ctl, \
                mock.patch("app.wginput.target_subnet", return_value=None):
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        self.assertEqual([c.args for c in ctl.call_args_list if c.args[1]["op"] != "stats"], [(self.d, {"op": "reload"})])

    def test_no_creation_without_the_awg_subnet(self):
        self.t.client_net = lambda: None
        with mock.patch.object(socksbox, "ensure", return_value=(None, None, ["waiting"])) as en, \
                mock.patch("app.wginput.target_subnet", return_value="10.8.2.0/24"):
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        self.assertIsNone(en.call_args.args[3])

    def test_clash_stops_it(self):
        write_conf(self.d, SCONF.replace("10.8.3.1/24", "10.8.1.1/24"))   # подсеть AmneziaWG (10.8.1.0/24)
        with mock.patch.object(socksbox, "ensure") as en, mock.patch.object(socksbox, "stop") as sp, \
                mock.patch("app.wginput.target_subnet", return_value=None):
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
            self.e._sync_socks_input(self.t, st(socks={"on": True}))
        en.assert_not_called()
        self.assertEqual(sp.call_count, 2)
        self.assertIsNone(self.t.socks_net)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_input_failed"])

    def test_host_mode(self):
        """Режим хоста (часть 3в2; подробно — tests/test_v127_socks4.py): вход создаётся тот же, но со связью-«кабелем» к
        хосту — без сети Docker и без пары к мосту маршрутизатора."""
        cab = socksbox.cable_layout("10.255.255.240/28")
        with mock.patch.object(socksbox, "ensure", return_value=(None, NET, [])) as en, \
                mock.patch.object(socksbox, "pick_cable", return_value=cab), \
                mock.patch.object(socksbox, "stop") as sp, \
                mock.patch("app.wginput.target_subnet", return_value="10.8.2.0/24"):
            self.e._sync_socks_input(system.HostTarget("awg0"), st(socks={"on": True}))
        self.assertIs(en.call_args.args[0], cab)
        self.assertIsNone(en.call_args.kwargs["router_pid"])
        sp.assert_not_called()


class GuardPassTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "HOST_ROOT", "")):
            p.start()
            self.addCleanup(p.stop)
        self.t, self.e = tr.FakeRouter(tr.FakeSrv(own=True)), tr.eng()
        self.srv = FakeSocks(self.d)
        self.t.socks, self.t.socks_net = self.srv, NET
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)

    def guard(self, s=None):
        self.e._socks_guarded = None
        self.e._guard_socks(self.t, s or st(), self.srv)

    def test_guard_with_link(self):
        self.guard()
        self.assertEqual(self.e._socks_guarded, self.srv.key)
        nft = next(c for c in self.srv.calls if c[:2] == ["nft", "-f"])
        self.assertIn('oifname "eth3" rt ip nexthop', nft[-1])
        with open(socksbox.guard_path(self.d)) as f:
            self.assertIn(routernet.LINK_TOKEN, f.read())               # файл — для socksstart при запуске
        self.assertTrue(self.srv.local and self.srv.rule and self.srv.way)

    def test_no_link_no_port(self):
        self.srv.link_if = None
        self.guard()
        self.assertIsNone(self.e._socks_guarded)
        nft = next(c for c in self.srv.calls if c[:2] == ["nft", "-f"])
        self.assertIn('oifname "awgr-nolink"', nft[-1])
        self.assertFalse(self.srv.way)

    def test_by_fact(self):
        self.guard()
        for part in ("tables", "local", "rule", "way", "file"):
            n = len(self.srv.calls)
            if part == "tables":
                self.srv.tables.clear()
            elif part == "file":
                os.unlink(socksbox.guard_path(self.d))
            else:
                setattr(self.srv, part, False)
            self.guard()
            self.assertTrue(any(c[:2] == ["nft", "-f"] for c in self.srv.calls[n:]), part)
            self.assertEqual(self.e._socks_guarded, self.srv.key)
        n = len(self.srv.calls)
        self.guard()
        self.assertFalse(any(c[:2] == ["nft", "-f"] for c in self.srv.calls[n:]))   # всё на месте — не трогать

    def test_failed_closed_and_said(self):
        self.srv.fail_nft = True
        self.guard()
        self.guard()
        self.assertIsNone(self.e._socks_guarded)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.guard_closed_socks"])

    def test_dns_on_the_server(self):
        self.guard(st(panel_dns=True))
        nft = next(c for c in self.srv.calls if c[:2] == ["nft", "-f"])
        self.assertIn(f"dnat ip to {LAY['router']}:53", nft[-1])


class PortPassTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(config, "HOST_ROOT", "")):
            p.start()
            self.addCleanup(p.stop)
        write_conf(self.d)
        self.t, self.e = tr.FakeRouter(tr.FakeSrv(own=True)), tr.eng()
        self.srv = FakeSocks(self.d)
        self.t.socks, self.t.socks_net = self.srv, NET
        self.e._socks_guarded = self.srv.key
        self.e._socks_fw_ok = True          # файрвол порта стоит (этап 2.4, часть 4: без него порт не передаётся)
        self.e.ruleset = f"... {NET} ..."

    def run_port(self, stats):
        with mock.patch.object(socksbox, "control", return_value=stats) as ctl, \
                mock.patch.object(socksbox, "hand_port", return_value={"ok": True}) as hp:
            self.e._sync_socks_port(self.t)
        return ctl, hp

    def test_handed_when_missing(self):
        _, hp = self.run_port({"tcp": [], "udp": []})
        hp.assert_called_once_with(self.d, 4777, (), {"tcp": [], "udp": []})

    def test_not_again_when_there(self):
        _, hp = self.run_port({"tcp": [4777], "udp": [4777]})
        hp.assert_not_called()

    def test_only_after_the_guard(self):
        self.e._socks_guarded = None
        ctl, hp = self.run_port({"tcp": [], "udp": []})
        ctl.assert_not_called()
        hp.assert_not_called()

    def test_only_after_the_router_rules(self):
        self.e.ruleset = "without it"
        ctl, hp = self.run_port({"tcp": [], "udp": []})
        hp.assert_not_called()

    def test_busy_said_once(self):
        with mock.patch.object(socksbox, "control", return_value={"tcp": [], "udp": []}), \
                mock.patch.object(socksbox, "hand_port", side_effect=OSError(98, "Address in use")):
            self.e._sync_socks_port(self.t)
            self.e._sync_socks_port(self.t)
        self.assertEqual([c.args[1].key for c in self.e.event.call_args_list], ["ev.socks_port_failed"])


class ClientsTest(unittest.TestCase):
    """Маршрутизатор знает пользователей: их адреса и личные настройки — из файла входа, пока он включён."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        p = mock.patch.object(config, "HOST_ROOT", "")
        p.start()
        self.addCleanup(p.stop)
        write_conf(self.d, with_users(("aaaa1111", "p" * 20, "10.8.3.2", True),
                                      ("bbbb2222", "q" * 20, "10.8.3.3", False)).render())
        self.t = tr.FakeRouter(tr.FakeSrv(own=True))
        self.sm = users.ServerManager(mock.Mock(store=mock.Mock(peek=lambda f: f({}))))

    def test_listed_from_disk_while_on(self):
        self.t.socks_net, self.t.socks_files = NET, socksbox.files(self.d)
        got = [c for c in self.sm.list_clients(self.t) if c["proto"] == "socks"]
        self.assertEqual([(c["ip"], c["enabled"]) for c in got], [("10.8.3.2", True), ("10.8.3.3", False)])

    def test_not_while_off(self):
        self.t.socks_net, self.t.socks_files = None, socksbox.files(self.d)
        self.assertFalse([c for c in self.sm.list_clients(self.t) if c["proto"] == "socks"])



_FW = {}


def setUpModule():
    """Файрвол порта SOCKS5 (этап 2.4, часть 4; socksbox.fw_*) — подделкой во всём модуле: socksbox.remove и проход зовут
    его, а настоящий nsenter в хост от root поменял бы файрвол самой машины тестов (от nobody — ошибка). Свои проверки
    файрвола — tests/test_v127_socks5.py. Заменой атрибута, а не mock.patch(...).start(): mock.patch.stopall в чьей-то
    очистке снял бы и её."""
    for name, val in (("fw_sync", []), ("fw_drop", []), ("fw_nft_ok", True)):
        _FW[name] = getattr(socksbox, name)
        setattr(socksbox, name, (lambda v: lambda *a, **k: v)(val))


def tearDownModule():
    for name, fn in _FW.items():
        setattr(socksbox, name, fn)
    _FW.clear()

if __name__ == "__main__":
    unittest.main()
