"""Исправления проверки Я, чат 1б — пересылка и смена пути: Я4б.14, Я4б.15, Я1а.01, 02, 04, 07, 08, 10, 14, Я14.13, Я12.01, Я12.04 и
решение 6 (уведомления «Открытые соединения оборвутся» нет). Пересылка — в настоящем ядре (root, `unshare -n`, tun и veth): что ушло
наружу и в какую сторону, говорит само ядро, а не текст правил. Каждый тест красный без своего исправления."""
import contextlib
import io
import json
import logging
import os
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
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sox_net  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s31f as s31f  # noqa: E402
import tun_net as tn  # noqa: E402
from app import awgserver, balance, config, ctflush, nftgen, panel, routernet, socksbox, system, uitext  # noqa: E402
from app.engine import Engine, common  # noqa: E402
from app.i18n import Msg  # noqa: E402

INNER = os.environ.get("AWGR_YA1B_INNER")
KERNEL = os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter") and os.path.exists(tn.DEV)
LAY = tr.LAY
SITE, HOP = "203.0.113.5", "198.51.100.9"
CLI, DIRECT, TUN = "10.8.1.2", "10.8.1.3", "10.99.1.2"        # клиент с выходом, клиент «Напрямую», наш адрес в туннеле выхода


# ============================================================================================ настоящее ядро: пересылка
def kernel_cases():
    class Rules(unittest.TestCase):
        """Сеть правил панели, как в жизни: клиенты, выход 1 (awgr1) и карта сервера (eth0). Режим хоста: клиенты — на awg0, туннель
        1280. Режим контейнера: клиенты — за связью (1500), а туннель 1280 — у входа."""

        def lay(self, mode):
            self.stack = contextlib.ExitStack()
            self.addCleanup(self.stack.close)
            host = mode == "host"
            sox_net.link_up("lo")
            for k in ("ip_forward", "conf.all.src_valid_mark"):
                sox_net.sysctl(f"net.ipv4.{k}", 1)
            for k in ("all", "default"):
                sox_net.sysctl(f"net.ipv4.conf.{k}.rp_filter", 2)
            self.wan = tn.Tun("eth0", 1500, "192.0.2.10/24")
            self.cl = tn.Tun("awg0", 1280, "10.8.1.1/24") if host else tn.Tun("eth1", 1500, LAY["router"] + "/28")
            self.ex = tn.Tun("awgr1", 1300, "169.254.200.1/32")
            for x in (self.wan, self.cl, self.ex):
                self.stack.callback(x.close)
            sox_net.route(dev="eth0")
            sox_net.batch("route replace unreachable default metric 4096 table 2001")
            sox_net.batch("route replace default dev awgr1 table 2001")
            sox_net.batch(f"rule add fwmark {nftgen.mark_for(1):#x} lookup 2001 priority 20001")
            kw = {"host_nft": True} if host else {"link": {"subnets": ["10.8.1.0/24"], "net": LAY["subnet"]}}
            text = nftgen.generate(self.cl.name, {}, [{"num": 1, "snat": TUN, "mtu": 1300}], {"rules": [], "default": 1},
                                   {DIRECT: {"rules": [], "default": "direct"}}, own_nets=["10.8.1.0/24"], late=[(1, TUN)], **kw)
            if host:                            # «Напрямую» на хосте подменяет PostUp сервера
                text += "table ip nat {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n" \
                        "\t\toifname \"eth0\" masquerade\n\t}\n}\n"
            subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)
            if not host:                        # маршруты к клиентам — настоящим проходом
                srv = tr.FakeSrv()
                srv.files["/sys/class/net/awg0/mtu"] = "1280\n"
                t = tr.FakeRouter(srv)
                t.files["/sys/class/net/eth1/mtu"] = "1500\n"
                t.ns = lambda cmd, **kw: sox_net.ip(cmd[1:])
                os.makedirs(common.RUN_DIR, exist_ok=True)
                with mock.patch.object(config, "DRY_RUN", False):
                    tr.eng()._router_ready(t)
            for x in (self.wan, self.cl, self.ex):
                x.got()                         # что ядро сказало само, пока всё вставало

        def seen(self):
            """Куда что ушло: (карта сервера, клиентам, в выход)."""
            return self.wan.got(), self.cl.got(), self.ex.got()

        def talk(self, src=CLI):
            """Клиент и сайт поговорили: запись соединения есть. → адрес, от которого клиента видит сайт."""
            way, back = (self.ex, TUN) if src == CLI else (self.wan, "192.0.2.10")
            self.cl.put(tn.udp(src, 5000, SITE, 4000))
            self.assertEqual(way.got(), [f"UDP {back}:5000->{SITE}:4000 len 29"])
            way.put(tn.udp(SITE, 4000, back, 5000, 72))
            self.assertEqual(self.seen(), ([], [f"UDP {SITE}:4000->{src}:5000 len 100"], []))
            return back

    class ForwardCase(Rules):
        def from_the_exit_only_to_clients(self, mode):
            self.lay(mode)
            self.talk()
            for what, pkt in (
                    ("ответ сайта, чью запись убрали", tn.udp(SITE, 4001, TUN, 5777, 50)),
                    ("то же, TCP", tn.tcp(SITE, 443, TUN, 5778, 0x18, 5, 5, 40)),
                    ("выходной сервер — в интернет", tn.udp("10.99.1.1", 53, "8.8.8.8", 53)),
                    ("он же с адресом клиента", tn.udp("10.8.1.77", 53, "8.8.8.8", 53)),
                    ("он же — соседу сервера", tn.tcp("10.99.1.1", 4444, "192.0.2.1", 22)),
                    ("он же — клиенту", tn.tcp("10.99.1.1", 4444, CLI, 22))):
                self.ex.put(pkt)
                self.assertEqual(self.seen(), ([], [], []), what)
            # к клиенту — ответы и ошибки о его пакетах, как раньше
            self.ex.put(tn.too_big(HOP, tn.udp(TUN, 5000, SITE, 4000, 1000), 900))
            self.assertEqual(self.seen(), ([], [f"ICMP 3/4 {HOP}->{CLI} about {CLI}->{SITE}"], []))

        def test_from_the_exit_only_to_clients_host(self):
            self.from_the_exit_only_to_clients("host")

        def test_from_the_exit_only_to_clients_router(self):
            self.from_the_exit_only_to_clients("router")

        def errors(self, mode):
            """Ошибки ICMP самого сервера: сайту — туда же, куда соединение; клиенту о его пакетах — клиенту."""
            self.lay(mode)
            me = self.cl.name == "awg0" and "10.8.1.1" or LAY["router"]
            for src, way in ((CLI, 2), (DIRECT, 0)):
                back = self.talk(src)
                into = (self.wan, self.cl, self.ex)[way]
                for what, pkt, icmp in (("велик", tn.udp(SITE, 4000, back, 5000, 1262), "3/4"),
                                        ("кончился срок", tn.udp(SITE, 4000, back, 5000, 9, ttl=1), "11/0")):
                    into.put(pkt)
                    want = [[], [], []]
                    want[way] = [f"ICMP {icmp} {back}->{SITE} about {SITE}->{back}"]
                    self.assertEqual(list(self.seen()), want, (what, src))
                self.cl.put(tn.udp(src, 5000, SITE, 4000, 9, ttl=1))        # traceroute клиента
                self.assertEqual(self.seen(), ([], [f"ICMP 11/0 {me}->{src} about {src}->{SITE}"], []), src)
            self.cl.put(tn.udp(CLI, 5000, SITE, 4000, 1322))                # не влез в туннель выхода: клиент должен узнать
            self.assertEqual(self.seen(), ([], [f"ICMP 3/4 {me}->{CLI} about {CLI}->{SITE}"], []))

        def test_errors_host(self):
            self.errors("host")

        def test_errors_router(self):
            self.errors("router")

    class InputCase(unittest.TestCase):
        """Режим контейнера целиком: устройство с обычной картой (1500) за роутером-клиентом — вход, у которого **две** дороги: связь
        и своя сеть Docker (eth0 — tun: что вход отправил туда, то и прочитано), — маршрутизатор (эта сеть) — сайт. Настоящие
        страж, правила и маршруты. Туннель клиентов — 1420."""

        def setUp(self):
            self.stack = contextlib.ExitStack()
            self.addCleanup(self.stack.close)
            self.far, self.inp, self.net = (sox_net.Space() for _ in range(3))
            for x in (self.net, self.inp, self.far):
                self.stack.callback(x.close)
            self.inp.wire("eth1", "eth1")
            self.net.wire("eth0", "i0")
            self.far.wire("awg0", "f0", other=self.inp)
            os.makedirs(common.RUN_DIR, exist_ok=True)

            def router():
                for dev, a in (("lo", None), ("eth1", LAY["router"] + "/28"), ("eth0", "192.0.2.1/24")):
                    sox_net.link_up(dev)
                    if a:
                        sox_net.addr(dev, a)
                sox_net.route(via="192.0.2.2")
                sox_net.addr("lo", "10.8.2.9/32")           # клиент другого протокола: его адрес приходит из маршрутизатора
                sox_net.sysctl("net.ipv4.ip_forward", 1)
                self.nft(nftgen.generate("eth1", {}, [], {"rules": [], "default": "direct"}, {},
                                         link={"subnets": ["10.8.1.0/24"], "net": LAY["subnet"]}, own_nets=["10.8.1.0/24"])
                         + "table ip t {\n\tchain p {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n"      # как посредник
                           "\t\ttcp dport 443 redirect to :10443\n\t}\n}\n")

            def inp():
                for dev, a, m in (("lo", None, 0), ("eth1", LAY["awg"] + "/28", 0), ("awg0", "10.8.1.1/24", 1420)):
                    sox_net.link_up(dev, m)
                    if a:
                        sox_net.addr(dev, a)
                for k, v in (("ip_forward", 1), ("conf.all.rp_filter", 2), ("icmp_ratelimit", 0)):
                    sox_net.sysctl(f"net.ipv4.{k}", v)
                self.docker = tn.Tun("eth0", 1500, "172.17.0.4/16")
                sox_net.route(via="172.17.0.1")
                self.nft(routernet.guard_ruleset("awg0", LAY, "10.8.1.0/24", link="eth1"))
                sox_net.ip(["-force", "-batch"], "\n".join(routernet.guard_routes("awg0", LAY, "10.8.1.0/24", "eth1")))

            def far():
                for dev in ("lo", "f0"):
                    sox_net.link_up(dev)
                sox_net.addr("f0", CLI + "/24")
                sox_net.route(via="10.8.1.1")

            def net():
                for dev, a in (("lo", SITE + "/32"), ("i0", "192.0.2.2/24")):
                    sox_net.link_up(dev)
                    sox_net.addr(dev, a)
            for x, fn in ((None, router), (self.inp, inp), (self.far, far), (self.net, net)):
                x.run(fn) if x else fn()
            self.stack.callback(self.docker.close)
            self.ready("1420\n")

        @staticmethod
        def nft(text):
            subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)

        def ready(self, mtu):
            srv = tr.FakeSrv()
            srv.files["/sys/class/net/awg0/mtu"] = mtu
            t = tr.FakeRouter(srv)
            t.files["/sys/class/net/eth1/mtu"] = "1500\n"
            t.ns = lambda cmd, **kw: sox_net.ip(cmd[1:])
            with mock.patch.object(config, "DRY_RUN", False):
                tr.eng()._router_ready(t)

        def sock(self, where, at=None, to=None, kind=socket.SOCK_STREAM):
            def go():
                s = socket.socket(socket.AF_INET, kind)
                self.stack.callback(s.close)
                s.settimeout(3)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if at:
                    s.bind(at)
                if to:
                    s.connect(to)
                elif at and kind == socket.SOCK_STREAM:
                    s.listen(8)
                return s
            return where.run(go) if where else go()

        def feed(self, srv):
            """Сайт отдаёт мегабайт, не дожидаясь вопроса."""
            def go():
                with contextlib.suppress(OSError):
                    c, _ = srv.accept()
                    with c:
                        c.sendall(bytes(1 << 20))
            threading.Thread(target=go, daemon=True).start()

        def quiet(self):
            """Мимо маршрутизатора, в сеть Docker входа, — ничего."""
            self.assertEqual(self.docker.got(), [])

        def test_sites_open_behind_a_client_router(self):
            """Я4б.14: сайт (и посредник, и программа выходов — они сами говорят с клиентом) шлёт столько, сколько влезет в туннель, —
            и когда сообщений «пакет велик» не слышит: так закрыты многие сайты."""
            self.net.run(self.nft, "table ip t {\n\tchain i {\n\t\ttype filter hook input priority 0;\n\t\tip protocol icmp drop\n\t}\n}\n")
            self.ready("не прочитался")                     # и маршрут без размера: держит одна строка стража
            for srv, port in ((self.sock(self.net, (SITE, 5001)), 5001), (self.sock(None, ("0.0.0.0", 10443)), 443)):
                self.feed(srv)
                s, n = self.sock(self.far, to=(SITE, port)), 0
                while d := s.recv(1 << 18):
                    n += len(d)
                self.assertEqual(n, 1 << 20, port)
            self.quiet()

        def test_new_connections_to_a_client_only_from_the_router(self):
            """Я4б.15: выход SOCKS5 — прокси на устройстве клиента: программа выходов ходит к нему с адреса маршрутизатора. Никто
            другой из связи к клиентам не попадает."""
            srv = self.sock(self.far, (CLI, 1080))
            s = self.sock(None, to=(CLI, 1080))
            self.assertEqual(srv.accept()[0].close() or s.getpeername(), (CLI, 1080))
            self.sock(self.far, ("10.8.1.2", 1081), kind=socket.SOCK_DGRAM)
            for at in (("10.8.2.9", 0), ("192.0.2.1", 0)):
                with self.assertRaises(TimeoutError, msg=at):
                    self.sock(None, at, (CLI, 1080))
            self.quiet()

        def test_errors_of_the_input_stay_in(self):
            """Я1а.10: ошибки ICMP о соединениях клиентов вход в свою сеть Docker не шлёт — хостинг видел бы адрес сайта; клиенту о
            его пакетах — шлёт. «Пакет велик» сайту отвечает маршрутизатор."""
            site = self.sock(self.net, (SITE, 4000), kind=socket.SOCK_DGRAM)
            site.setsockopt(socket.IPPROTO_IP, 10, 2)               # IP_MTU_DISCOVER = IP_PMTUDISC_DO: запрет дробления
            cli = self.sock(self.far, to=(SITE, 4000), kind=socket.SOCK_DGRAM)
            cli.setsockopt(socket.IPPROTO_IP, 11, 1)                # IP_RECVERR
            cli.send(b"?")
            _, me = site.recvfrom(100)
            self.assertEqual(me[0], "192.0.2.1")
            self.ready("не прочитался")
            site.sendto(bytes(1450), me)                            # маршрутизатор размера не знает: отвечает вход
            self.quiet()
            self.ready("1420\n")
            site.sendto(bytes(1450), me)
            self.quiet()
            with self.assertRaises(OSError) as e:                   # EMSGSIZE: сайт узнал
                site.sendto(bytes(1450), me)
            self.assertEqual(e.exception.errno, 90)
            site.sendto(b"ok", me)
            self.assertEqual(cli.recv(100), b"ok")
            cli.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            cli.send(b"?")
            with self.assertRaises(OSError) as e:                   # EHOSTUNREACH: срок кончился на входе
                cli.recv(100)
            self.assertEqual(e.exception.errno, 113)
            self.inp.run(lambda: sox_net.route(CLI + "/32", kind=7))    # устройства нет («узла нет» WireGuard)
            site.sendto(b"late", me)
            self.quiet()
            # остальное из входа — как было: чужой стучится в закрытый порт
            self.docker.put(tn.udp(HOP, 999, "172.17.0.4", 9))
            self.assertEqual(self.docker.got(), [f"ICMP 3/3 172.17.0.4->{HOP} about {HOP}->172.17.0.4"])

    return [ForwardCase, InputCase]


if INNER:
    ForwardCase, InputCase = kernel_cases()


@unittest.skipUnless(KERNEL, "нужны root, nft, tun и своя сеть")
class KernelTest(unittest.TestCase):
    """Каждая проверка — в своей сети и своём процессе."""


for _c in kernel_cases():
    for _n in unittest.TestLoader().getTestCaseNames(_c):
        _t = s31f._in_a_network_of_its_own(_c.__name__, _n, "tests.test_v127_ya1b", "AWGR_YA1B_INNER")
        _t.__doc__ = getattr(_c, _n).__doc__
        setattr(KernelTest, _n, _t)
del _c


# ================================================================================================= смена пути
OLD, ANY = "198.51.100.7", "203.0.113.80"           # сайт из списка сетей l1, любой другой


def pol(default="direct@system", drules=(), rules=(), names=None):
    return {"rules": [list(r) for r in rules], "default": default, "drules": [list(r) for r in drules], **({"names": names} if names else {})}


def conn(dst=ANY, dport=443, proto=socket.IPPROTO_TCP, src=CLI, rsrc=None, mark=0):
    return {"src": src, "dst": dst, "proto": proto, "sport": 40000, "dport": dport, "mark": mark, "rdst": "192.0.2.10", "rsrc": rsrc or dst}


class FirstDomainRuleTest(unittest.TestCase):
    """Я1а.04: добавили первое правило по сайту — начатая загрузка с него шла прежним путём, пока не кончится: ядро ведёт к посреднику
    только новые соединения. Имени по записи не видно, поэтому рвутся веб-соединения, чей путь мог смениться, — и только они."""

    def gone(self, new, *conns, old=None):
        job = {"clients": {CLI: {"old": old or pol(), "new": new}}, "lists": {"l1": ["198.51.100.0/24"]}, "skip": nftgen.LOCAL_NETS,
               "quic": [CLI]}
        return [(e["dst"], e["dport"], e["proto"]) for e in ctflush.changed(job, list(conns))]

    def test_what_is_closed(self):
        new = pol(drules=[[["d"], "up:u1"]], names=["up:u1"])
        web, http = conn(), conn(dport=80)
        self.assertEqual(self.gone(new, web, http), [(ANY, 443, 6), (ANY, 80, 6)])
        self.assertEqual(self.gone(new, conn(dport=22), conn(proto=17), conn("192.168.1.5"), conn(src="10.8.1.9"),
                                   conn(rsrc="10.8.1.1")), [])          # не сайт, местная сеть, чужой клиент, у посредника — свои
        self.assertEqual(self.gone(pol(drules=[[["d"], "block"]], names=["block"]), web), [(ANY, 443, 6)])

    def test_the_same_way_is_left(self):
        """Сайт ведут туда же, куда всё остальное, — загрузки клиента живут; с адресом, который шёл иначе, путь мог смениться."""
        by_net = [[["l1"], "up:u2"]]
        new = pol("up:u1", [[["d"], "up:u1"]], by_net, ["up:u1"])
        self.assertEqual(self.gone(new, conn(), conn(OLD), old=pol("up:u1", rules=by_net)), [(OLD, 443, 6)])

    def test_the_rule_is_gone(self):
        self.assertEqual(self.gone(pol(), conn(), old=pol(drules=[[["d"], "up:u1"]])), [])


class RunDropsTest(unittest.TestCase):
    """Задание для ctflush.py и его ответ (_run_drops)."""

    def setUp(self):
        self.e = e = Engine.__new__(Engine)
        e._cidrs = lambda lid: []
        e.clients = [{"ip": CLI, "public_key": "a", "proto": "awg"}, {"ip": "10.8.3.5", "public_key": "s", "proto": "socks"}]
        self.t = mock.Mock(key="k1", socks=mock.Mock(hd="/hd"))
        self.said, self.cut = [], []
        self.answer = '{"seen": 1, "deleted": 1}'
        self.t.ns.side_effect = self.ns
        for obj, name, new in ((config, "DRY_RUN", False), (socksbox, "sites", lambda hd, users: []),
                               (socksbox, "cut", lambda hd, conns: self.cut.append(conns) or len(conns))):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def ns(self, cmd, input=None, **kw):  # noqa: A002
        self.said.append(json.loads(input))
        if isinstance(self.answer, Exception):
            raise self.answer
        return mock.Mock(stdout=self.answer, stderr="", returncode=0)

    def go(self, *ips, old=None, new=None):
        self.said.clear()
        self.e._drops = {ip: {"old": old or pol(), "new": new or pol("up:u1")} for ip in ips}
        self.e._run_drops(self.t, {})
        return self.said

    def test_names_only_when_the_rules_by_name_changed(self):
        d1, d2 = [["d"], "up:u1"], [["e"], "block"]
        job, = self.go(CLI, new=pol(drules=[d1, d2]))
        self.assertEqual((job["clients"][CLI]["new"]["names"], job["quic"]), (["block", "up:u1"], [CLI]))
        for old, new in ((pol(drules=[d1]), pol("up:u2", [d1])), (pol(drules=[d1]), pol("up:u2"))):
            job, = self.go(CLI, old=old, new=new)
            self.assertNotIn("names", job["clients"][CLI]["new"])

    def test_socks_users(self):
        """Приложение, которое только читает, узнало бы об обрыве через минуты: соединения, чьи записи ctflush убрал, сбрасывает программа."""
        self.answer = json.dumps({"seen": 1, "deleted": 1, "gone": [["10.8.3.5", ANY]]})
        job, = self.go(CLI, "10.8.3.5", new=pol(drules=[[["d"], "up:u1"]]))
        self.assertEqual((job["tell"], self.cut), (["10.8.3.5"], [[["10.8.3.5", ANY]]]))
        job, = self.go(CLI)
        self.assertNotIn("tell", job)

    def test_no_answer_is_asked_again(self):
        """Я14.13: ctflush убит (мало памяти) или не уложился в срок — смену повторяет следующий проход, иначе начатый звонок молчит.
        Ядро не умеет вовсе — не вечно."""
        for bad in ("", "Killed", subprocess.TimeoutExpired("x", 60)):
            self.answer = bad
            first, = [dict(x) for x in self.go(CLI)]
            self.answer = '{"seen": 1, "deleted": 1}'
            self.assertEqual(self.go(), [first])
            self.assertEqual(self.go(), [])
        self.answer = ""
        self.go(CLI)
        self.assertEqual([len(self.go()) for _ in range(4)], [1, 1, 0, 0])
        self.go(CLI)
        self.assertEqual(len(self.go("10.8.3.5")), 2)                   # и новая смена — рядом, после прежней
        self.t.key = "k2"                                               # сеть новая: прежних записей в ней нет
        self.assertEqual(self.go(), [])

    def test_through_a_proxy_exit(self):
        """Клиент идёт через выход SOCKS5: соединение держит программа выходов, и без её «оборвать» оно осталось бы на прежнем выходе."""
        e, asked = self.e, []
        e.sox = object()
        e.sox_ask = lambda q: asked.append(q) or ({"cut": 1} if q["op"] == "cut" else {"conns": [[CLI, ANY, "u1", 6, 443], [CLI, OLD, "u1", 6, 22]]})
        self.go(CLI, old=pol("up:u1"), new=pol("up:u1", [[["d"], "direct@system"]]))
        self.assertEqual([q["conns"] for q in asked if q["op"] == "cut"], [[[CLI, ANY]]])

    def test_the_program_itself(self):
        """ctflush.py целиком: удаляет и говорит, чьи соединения TCP удалил."""
        job = {"clients": {CLI: {"old": pol(), "new": pol(drules=[[["d"], "up:u1"]], names=["up:u1"])}}, "quic": [CLI], "tell": [CLI]}
        out = io.StringIO()
        with mock.patch.object(ctflush, "dump", return_value=[conn(), conn(dport=22), conn(proto=17, mark=ctflush.QUIC_CT_BIT)]), \
                mock.patch.object(ctflush, "delete", side_effect=lambda s, e: len(e)), mock.patch.object(ctflush.socket, "socket"), \
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(job))), contextlib.redirect_stdout(out):
            ctflush.main()
        self.assertEqual(json.loads(out.getvalue()), {"seen": 3, "deleted": 2, "gone": [[CLI, ANY]]})


# ================================================================================================= «Проверка маршрута», скорость прохода
class StrictTraceTest(unittest.TestCase):
    """Я1а.08: правила по доменам не работают, а стоит «тогда блокировать весь трафик их клиентов» — у клиента не открывается ничего, а
    проверка называла выход. Слова — те же, что на «Маршрутизации»."""

    def setUp(self):
        self.e = e = panel.engine
        self.st0 = panel.store.snapshot()
        self.addCleanup(lambda: panel.store.mutate(lambda s: (s.clear(), s.update(self.st0))))
        rule = {"id": "r_s", "lists": ["dl"], "outbound": "block", "enabled": True, "comment": ""}
        panel.store.mutate(lambda s: (s["routing"].update(rules=[], default="direct", strict=True, balance={"on": False, "skip": []}),
                                      s["clients"].clear(),
                                      s["clients"].update(k1={"outbound": "inherit", "rules_mode": "custom", "rules": [rule]})))
        who = [{"public_key": "k1", "ip": "10.8.1.77", "proto": "awg"}, {"public_key": "k2", "ip": "10.8.1.78", "proto": "awg"}]
        for name, new in (("clients", who), ("_pol_memo", None), ("strict_on", True), ("domain_lists", lambda st: {"dl"})):
            p = mock.patch.object(e, name, new, create=True)
            p.start()
            self.addCleanup(p.stop)

    def ask(self, pk, ip="203.0.113.80"):
        r = self.e.trace(pk, ip)
        return r["result"], r["effective"], r["steps"][0].key

    def test_what_is_closed_is_said(self):
        self.assertEqual(self.ask("k1"), ("block", "block", "rt.strict_now"))
        self.assertEqual(self.ask("k2")[0], "direct")                               # у него правил по доменам нет
        self.assertEqual(self.ask(None)[0], "direct")
        self.assertEqual(self.ask("k1", "192.168.1.1"), ("direct", "direct", "tr.local"))     # местные сети блок не трогает
        self.e.strict_on = False
        self.assertEqual(self.ask("k1")[2], "tr.client_rules")

    def test_general_rules(self):
        panel.store.mutate(lambda s: s["routing"].update(rules=s["clients"]["k1"]["rules"]))
        self.assertEqual([self.ask(k)[2] for k in (None, "k2", "@wg")], ["rt.strict_now"] * 3)

    def test_the_bot_says_it_too(self):
        from app import tgbot
        b, sent = tgbot.Bot.__new__(tgbot.Bot), []
        b.ops = mock.Mock()
        b.ops.trace.return_value = {"result": "block", "effective": "block", "ip": "203.0.113.80", "steps": [Msg("rt.strict_now")]}
        b._send = lambda c, text, *a: sent.append(text)
        b.out_label = lambda c, out, st: out
        for lang, d in uitext.dicts().items():
            b.do_route({"lang": lang}, "203.0.113.80")
            self.assertEqual(sent.pop().split("\n")[1:], [d["rt.strict_now"]], lang)


class PassCostTest(unittest.TestCase):
    """Лишняя работа прохода у больших серверов (Я12.01, Я12.04)."""

    def test_own_rules_are_not_for_an_unknown_client(self):
        """«Выход для клиента, о котором панель ещё не знает» своему правилу клиента не нужен: он складывал места всех остальных
        балансировок — цена росла квадратом числа таких правил."""
        e, asked = tr.eng(), []
        rule = {"id": "r", "lists": ["l"], "balance": ["a", "b"], "enabled": True}
        st = {"routing": {"rules": [rule]}, "clients": {k: {"rules_mode": "custom", "rules": [rule]} for k in ("k1", "k2")}, "upstreams": [],
              "settings": {}}
        e.clients = [{"public_key": k, "ip": f"10.8.1.{i}", "proto": "awg"} for i, k in enumerate(("k1", "k2", "k3"), 2)]
        e.balancer, e.traffic = balance.Balancer(), mock.Mock()
        e.traffic.take_recent_rules.return_value = {}
        e._bal_saved = {"default": {}, "rules": {}, "own": {}}
        e.rule_members = lambda st, r: [{"id": "a", "num": 1}, {"id": "b", "num": 2}]
        e.pending_exits = lambda st, ids: set()
        pick = balance.Balancer.pick
        with mock.patch.object(balance.Balancer, "pick", lambda b, m: asked.append(b) or pick(b, m)):
            e._balance_rules(st, 0.0)
        self.assertEqual((len(asked), set(e.rbal_new)), (1, {"r", "k1|r", "k2|r"}))         # только у общего правила
        self.assertIn(e.rbal_new["r"], ("a", "b"))
        self.assertEqual({g: set(p) for g, p in e.rbal_plan.items()}, {"r": {"k3"}, "k1|r": {"k1"}, "k2|r": {"k2"}})

    def test_the_subnet_is_read_once(self):
        srv = tr.FakeSrv()
        t = tr.FakeRouter(srv)
        awgserver.network_of.cache_clear()
        with mock.patch.object(awgserver, "parse", side_effect=awgserver.parse) as parse:
            self.assertEqual([t.client_net(), system._client_net(srv), system.input_nets(t)[0][0]], ["10.8.1.0/24"] * 3)
            self.assertEqual(parse.call_count, 1)
            srv.files[srv.conf_path] = srv.files[srv.conf_path].replace("10.8.1.", "10.9.1.")
            self.assertEqual(t.client_net(), "10.9.1.0/24")                         # подсеть сменили — ответ новый
            srv.files[srv.conf_path] = ""
            self.assertIsNone(t.client_net())


if __name__ == "__main__":
    unittest.main()
