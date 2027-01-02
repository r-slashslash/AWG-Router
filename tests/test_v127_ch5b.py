"""1.27.0, решения по проверке Ч, часть 5б — вход SOCKS5, сторона панели. Трафик пользователя считается там, где панель уже
видит его байты, и лимит действует (Ч3б.07); файлы сервера — оба или ни одного: на полном диске удалённый не остаётся с
доступом (Ч3б.02); порт, который держит другая программа, панель интернету не открывает (Ч3б.05); правило порта — после
запретов человека по адресу (Ч3б.03), его отказ — вслух (Ч3б.04, Ч6.20); вход сам дожидается файла стража, зависшая программа —
событие (Ч3б.06); порт — сразу, как программа запустилась (Ч2а2.02); прежний порт закрыт и при двух сменах подряд (Ч3б.08);
Docker молчит, а вход работает — это не «SOCKS5 не работает»; шесть поломок, которых не ловил ни один тест (Ч3б.09). Каждая
защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import errno
import http.client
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

from app import awgserver, config, limits, notify, socksbox, socksstart, system, users  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import dns as engine_dns  # noqa: E402
from app.engine import server as engine_server  # noqa: E402
from app.engine import sni as engine_sni  # noqa: E402
from app.i18n import Msg  # noqa: E402
from app.traffic import Traffic  # noqa: E402

import test_exit_traffic as tx  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_socks2 as s2  # noqa: E402

NET = "10.8.3.0/24"
SCONF = "[Interface]\nAddress = 10.8.3.1/24\nListenPort = 4777\n"
BOTH = {"internet": True, "local": True}
LOCAL = {"internet": False, "local": True}
GB = 1024 ** 3
JAN, FEB = 1796083200.0 - 310 * 86400, 1796083200.0 - 290 * 86400      # 25 января и 14 февраля 2026 (UTC)
ROOT_ONLY = os.geteuid() == 0 and shutil.which("unshare") and shutil.which("iptables-restore") and shutil.which("nft")


def keys_of(event):
    return [c.args[1].key for c in event.call_args_list]


# ============================================================================================ Ч3б.07: трафик и лимит
class TrafficTest(unittest.TestCase):
    """Пользователь SOCKS5 («S», 10.8.3.2) и клиент VPN («V», 10.8.1.2): итоги первого — из таблиц, второго — из awg show."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.t = Traffic(os.path.join(self.d, "t.json"))
        self.pk_of = {"10.8.3.2": "S", "10.8.1.2": "V"}

    def outs(self, now, **by):
        self.t.update_outs({(ip, ifn): v for (ip, ifn), v in by.pop("rows").items()}, tx.out_of, self.pk_of,
                           now=now, own={"S"}, **by)

    def test_counted_from_the_tables(self):
        self.outs(JAN, rows={("10.8.3.2", "awgr1"): [10, 20], ("10.8.3.2", "eth0"): [1, 2]}, fresh=True)
        self.outs(JAN, rows={("10.8.3.2", "awgr1"): [15, 40], ("10.8.3.2", "eth0"): [1, 2]})
        v = self.t.data["S"]
        self.assertEqual((v["total"], v["months"]), ([16, 42], {"2026-01": [16, 42]}))
        self.assertEqual(v["by_out"]["2026-01"], {"u1": [15, 40], "direct": [1, 2]})
        self.assertEqual(self.t.server, {"total": [16, 42], "months": {"2026-01": [16, 42]}})
        self.assertEqual(self.t.used("S", "total"), 58)

    def test_vpn_client_not_twice(self):
        """Клиент VPN — только по своему счётчику: таблица у него — лишь «по выходам»."""
        c = {"public_key": "V", "enabled": True, "live": {"rx": 0, "tx": 0}}
        self.t.update([c], now=JAN)
        self.t.update([{**c, "live": {"rx": 5, "tx": 7}}], now=JAN)
        self.outs(JAN, rows={("10.8.1.2", "awgr1"): [5, 7]}, fresh=True)
        self.assertEqual((self.t.data["V"]["total"], self.t.server["total"]), ([5, 7], [5, 7]))
        self.assertEqual(self.t.data["V"]["by_out"]["2026-01"], {"u1": [5, 7]})

    def test_off_and_on_does_not_count_the_past_again(self):
        """Лимит исчерпан в январе, человек выключен, в феврале включён: таблица не обнулялась — февраль с нуля."""
        row = ("10.8.3.2", "awgr1")
        self.outs(JAN, rows={row: [0, 10 * GB]}, fresh=True)
        off = {"public_key": "S", "enabled": False, "live": None, "proto": "socks"}
        self.t.update([off], now=JAN)
        self.outs(JAN, rows={row: [0, 10 * GB]})
        self.t.update([{**off, "enabled": True}], now=FEB)
        self.outs(FEB, rows={row: [0, 10 * GB]})
        self.assertEqual(self.t.month("S", "2026-02"), [0, 0])
        self.outs(FEB, rows={row: [0, 12 * GB]})
        self.assertEqual((self.t.month("S", "2026-02"), self.t.month("S", "2026-01")), ([0, 2 * GB], [0, 10 * GB]))
        self.assertEqual(self.t.total("S"), [0, 12 * GB])

    def test_domain_rules_count_too(self):
        """Сайты правил по доменам ведёт посредник, таблица их не видит."""
        rule = lambda ip, n: ("r1", "r1")  # noqa: E731
        self.t.update_sni(7, {"10.8.3.2|direct|0": [3, 4]}, {"direct"}, self.pk_of, now=JAN, rule_of=rule, own={"S"})
        self.t.update_sni(7, {"10.8.3.2|direct|0": [3, 9]}, {"direct"}, self.pk_of, now=JAN, rule_of=rule, own={"S"})
        self.assertEqual(self.t.total("S"), [3, 9])
        self.assertEqual(self.t.client_rules("S", "2026-01"), {"r1": [3, 9]})

    def test_personal_rule(self):
        """Трафик по личному правилу — его лимит читает client_rules: запись заводит и таблица правил, итоги — не она (иначе
        тот же трафик дважды)."""
        self.t.update_rules({("10.8.3.2", 0): [3, 4], ("10.8.1.2", 0): [1, 1]}, lambda ip, n: ("r1", None), self.pk_of,
                            now=JAN, fresh=True, own={"S"})
        self.assertEqual(self.t.client_rules("S", "2026-01"), {"r1": [3, 4]})
        self.assertEqual(self.t.total("S"), [0, 0])
        self.assertNotIn("V", self.t.data)          # клиенту VPN запись заводит его счётчик

    def test_the_engine_names_them(self):
        """Движок говорит учёту, у кого счётчика VPN нет, — на всех трёх дорогах: таблица, правила, посредник."""
        e = tr.eng()
        e.clients = [{"public_key": "S", "ip": "10.8.3.2", "proto": "socks"}, {"public_key": "V", "ip": "10.8.1.2", "proto": "awg"},
                     {"public_key": "W", "ip": "10.8.2.2", "proto": "wg"}, {"public_key": "O", "ip": "10.8.1.3"}]
        e.acct_state = e.racct_state = e.acct_error = e._acct_key = None
        e._acct_retry, e.traffic, e.store = 0.0, mock.Mock(), mock.Mock()
        e.store.snapshot.return_value = st = {"upstreams": [], "settings": {}, "routing": {}, "clients": {}}
        t = mock.Mock(kind="container", key="k", iface="awg0")
        t.ns.side_effect = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, json.dumps(tx.acct_json({})), "")
        stats = os.path.join(self.d, "sni.json")
        with open(stats, "w") as f:
            json.dump({"pid": 1, "bytes": {}}, f)
        with mock.patch.object(e, "labels_on", return_value=True), mock.patch.object(e, "rule_slots", return_value=[0]), \
                mock.patch.object(engine_sni, "SNI_STATS", stats), \
                mock.patch.object(system, "client_ifaces", return_value=["awg0"]):
            e._account(t, st)
            e._account_rules(t, st)
            e._sni_account()
        for fn in (e.traffic.update_outs, e.traffic.update_rules, e.traffic.update_sni):
            self.assertEqual(fn.call_args.kwargs["own"], {"S"}, fn)


class LimitTest(s2.Base):
    """Лимит трафика пользователя SOCKS5 выключает его — в файле панели и у программы."""

    def test_quota(self):
        pk = self.add()
        self.e.store.mutate(lambda st: st.setdefault("limits", {}).update({pk: {"quota": 10 * GB, "period": "month"}}))
        tf = Traffic(os.path.join(self.hd, "t.json"))
        for p in (mock.patch.object(self.e, "traffic", tf), mock.patch.object(self.e, "event")):
            p.start()
        ip = self.conf().peer(pk).ip
        rows = {(ip, "eth0"): [0, 0]}
        for got, on, said in ((9 * GB + GB // 2, True, ["ev.client_quota_warn"]), (10 * GB, False, ["ev.client_quota"])):
            self.e.event.reset_mock()
            rows[ip, "eth0"] = [0, got]
            self.e.clients = self.e.srv.list_clients(self.e.target)
            tf.update(self.e.clients)
            tf.update_outs(rows, tx.out_of, {ip: pk}, own=self.e._own_traffic(), fresh=True)
            limits.enforce(self.e)
            self.assertEqual(self.conf().peer(pk).enabled, on)
            self.assertEqual(len(s2.program_file(self.hd)["users"]), int(on))
            self.assertEqual([k for k in keys_of(self.e.event) if "quota" in k], said)
        self.assertEqual(tf.view(pk)["month_tx"], 10 * GB)

    def test_same_pass(self):
        """Лимиты — после таблиц учёта: трафик этого прохода выключает в этом же проходе, а не следующим."""
        h = tr.TargetRefreshTest()
        h.setUp()
        self.addCleanup(h.doCleanups)
        seen = []
        with mock.patch.object(limits, "enforce", side_effect=lambda e: seen.append("limits")), \
                mock.patch.object(Traffic, "update", lambda *a: seen.append("vpn")), \
                mock.patch.object(h.e, "_exit_quotas", side_effect=lambda st: seen.append("tables")):
            h.reconcile(tr.FakeRouter(tr.FakeSrv(pid=11, started="s1", own=True)))
        self.assertEqual(seen, ["vpn", "tables", "limits"])


# ============================================================================================ Ч3б.02: оба файла или ни одного
class DiskFull:
    """Места нет у n-й записи файла в папке d (fsync — там настоящий диск и говорит ENOSPC)."""

    def __init__(self, d, n):
        self.d, self.n, self.seen = os.path.realpath(d), n, 0
        self.real = os.fsync

    def __call__(self, fd):
        if os.readlink(f"/proc/self/fd/{fd}").startswith(self.d):
            self.seen += 1
            if self.seen == self.n:
                raise OSError(errno.ENOSPC, "No space left on device")
        return self.real(fd)


def leftovers(d):
    return [os.path.join(r, n) for r, _, ns in os.walk(d) for n in ns if ".awgr-" in n]


class WriteSocksTest(s2.Base):
    """Пользователи SOCKS5: что панель ответила, что в её файлах и кого пускает программа — всегда одно и то же."""

    def what(self, pk):
        p = self.conf().peer(pk)
        login = socksbox.login_of(p)[0] if p else self.login
        named = any(r["clientId"] == pk for r in s2.table(self.hd))
        return bool(p), bool(p and p.enabled), named, login in s2.program_file(self.hd)["users"]

    def test_every_write(self):
        for op, after in ((lambda pk: self.e.srv.delete_client(pk), (False, False, False, False)),
                          (lambda pk: self.e.srv.update_client(pk, enabled=False), (True, False, True, False))):
            n, failed = 0, 0
            while True:
                n += 1
                pk = self.add()
                self.login = socksbox.login_of(self.conf().peer(pk))[0]
                before = self.what(pk)
                self.assertEqual(before, (True, True, True, True))
                try:
                    with mock.patch.object(os, "fsync", DiskFull(self.hd, n)):
                        op(pk)
                except OSError:
                    failed += 1
                    self.assertEqual(self.what(pk), before, f"write {n}")
                    self.assertEqual(leftovers(self.hd), [], f"write {n}")      # недописанный — с паролями
                    continue
                self.assertEqual(self.what(pk), after)
                break
            self.assertEqual(failed, 3)         # файл пользователей, имена, файл программы


class Files(system.Target):
    """Сервер AmneziaWG на временной папке: файлы настоящие, `awg syncconf` — отметкой."""
    kind = "container"

    def __init__(self, root):
        super().__init__("amnezia-awg2", 1, "awg0", "/c/awg0.conf", "s")
        self.root, self.synced = root, 0

    def host_path(self, p):
        return self.root + p

    def sync(self, sc):
        self.synced += 1


class WriteVpnTest(unittest.TestCase):
    """Тот же порядок у AmneziaWG и WireGuard (код общий): там прохода, который сведёт расхождение, нет вовсе."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.t = Files(self.d)
        self.sm = users.ServerManager(mock.Mock(target=self.t, lock=threading.RLock()))
        self.sc = awgserver.parse("[Interface]\nAddress = 10.8.1.1/24\nListenPort = 5000\n")
        self.sc.peers.append(awgserver.Peer("A" * 43 + "=", "", "10.8.1.2/32"))
        self.rows = [{"clientId": "A" * 43 + "=", "userData": {"clientName": "phone"}}]
        p = mock.patch.object(self.sm, "list_clients", return_value=[])
        p.start()
        self.addCleanup(p.stop)
        self.sm._write(self.t, self.sc, self.rows)
        self.was = self.text()

    def text(self):
        return [self.t.read_file(p) for p in (self.t.conf_path, self.t.clients_table_path)]

    def test_names_not_written(self):
        self.t.synced = 0
        gone = awgserver.parse(self.was[0])
        gone.peers = []
        for n in (1, 2):
            with mock.patch.object(os, "fsync", DiskFull(self.d, n)), self.assertRaises(OSError):
                self.sm._write(self.t, gone, [])
            self.assertEqual((self.text(), self.t.synced, leftovers(self.d)), (self.was, 0, []), n)
        self.sm._write(self.t, gone, [])
        self.assertEqual((self.t.read_file(self.t.clients_table_path), self.t.synced), ("[]", 1))

    def test_modes_and_one_file(self):
        mode = lambda p: os.stat(self.d + p).st_mode & 0o777  # noqa: E731
        with mock.patch.object(os, "fsync", lambda fd: None):
            self.t.write_files([("/c/x", "1", 0o600), ("/c/y", "2", 0o644)])
        self.assertEqual((mode("/c/awg0.conf"), mode("/c/x")), (0o600, 0o600))
        self.assertTrue(mode("/c/y") & 0o400)
        self.sm._write(self.t, self.sc)                                     # без имён — только конфиг
        self.assertEqual(self.text()[1], self.was[1])

    def test_stopped_container_gets_both_at_once(self):
        """Контейнер не панелью, выключен: файлы — через Docker, одним архивом."""
        a = system.AwgOff("amnezia-awg", "awg0", "/opt/amnezia/awg/awg0.conf", "container")
        sent = []
        with mock.patch.object(system, "docker_api", side_effect=lambda m, p, **kw: sent.append((m, p, kw["body"]))):
            a.write_files([(a.conf_path, "C", 0o600), (a.clients_table_path, "T", 0o644)])
        import io
        import tarfile
        self.assertEqual([(m, p) for m, p, _ in sent], [("PUT", "/containers/amnezia-awg/archive?path=/opt/amnezia/awg")])
        with tarfile.open(fileobj=io.BytesIO(sent[0][2])) as tf:
            self.assertEqual([(m.name, m.mode, tf.extractfile(m).read()) for m in tf],
                             [("awg0.conf", 0o600, b"C"), ("clientsTable", 0o644, b"T")])


# ============================================================================================ Ч3б.03: место правила
def S(*rules):
    return ["-P INPUT DROP", *(f"-A INPUT {r}" for r in rules)]


def ours(port=4777, n=2):
    return [f"-p {p} -m {p} --dport {port} -m comment --comment awgr-socks-{port}-all -j ACCEPT" for p in ("tcp", "udp")][:n]


WANT = socksbox.fw_rules(4777, BOTH)["iptables"]
UFW = ["-j ufw-before-logging-input", "-j ufw-before-input", "-j ufw-after-input", "-j ufw-after-logging-input",
       "-j ufw-reject-input", "-j ufw-track-input"]
BAN = "-s 198.51.100.7/32 -j DROP"


class PlaceTest(unittest.TestCase):
    """Наши правила — после запретов человека по адресу, но раньше отказа всем; на месте — не трогать."""

    def at(self, *rules):
        """Номер, под которым правила встают (None — уже стоят верно)."""
        t = socksbox._fw_restore(S(*rules), WANT, 4777)
        if t is None:
            return None
        ls = t.splitlines()
        self.assertEqual((ls[0], ls[-1]), ("*filter", "COMMIT"))
        new = [x for x in ls if x.startswith("-I ")]
        self.assertEqual([x.split(" ", 3)[3] for x in new], WANT[::-1])        # под одним номером — с конца
        self.assertEqual(len({x.split()[2] for x in new}), 1)
        return int(new[0].split()[2])

    def test_where(self):
        for rules, at in (
                ((), 1),
                ((BAN,), 2),
                (("-s 203.0.113.0/24 -j REJECT --reject-with icmp-port-unreachable", "-s 192.0.2.1/32 -p tcp -j DROP"), 3),
                (UFW, 3),
                ((BAN, *UFW), 4),
                ([x.replace("ufw-", "ufw6-") for x in UFW], 3),                    # ip6tables: цепочки ufw6-…
                # набор адресов, fail2ban, своя цепочка для адреса
                (("-m set --match-set bad src -j DROP",), 2), (("-p tcp -j f2b-recidive",), 2),
                (("-m iprange --src-range 192.0.2.1-192.0.2.9 -j DROP",), 2), (("-s 192.0.2.1/32 -j LOGDROP",), 2),
                # запрет после чужих правил, которые порта прокси не касаются
                (("-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-i lo -j ACCEPT", "-m conntrack --ctstate INVALID -j DROP",
                  "-p tcp -m multiport --dports 22,3000:4000 -j REJECT", "-p icmp -j DROP", "-m limit --limit 5/min -j LOG", BAN,
                  "-j DROP"), 8),
                # дальше отказа всем — никогда: там порт был бы закрыт
                (("-j DROP", BAN), 1), (("-i eth0 -j REJECT", BAN), 1), (("-j MYFW", BAN), 1), (("-p tcp -j DROP", BAN), 1),
                (("-p tcp -m tcp --dport 4777 -j DROP", BAN), 1), (("-p tcp -m tcp --dport 4000:5000 -j DROP", BAN), 1),
                (("! -s 10.0.0.0/8 -j DROP", BAN), 1), (("-m set ! --match-set good src -j DROP", BAN), 1),
                # разрешение адресу — не запрет
                (("-s 192.0.2.1/32 -j ACCEPT",), 1)):
            self.assertEqual(self.at(*rules), at, rules)

    def test_own_chains_by_what_is_in_them(self):
        """Своя цепочка человека или программы: одни запреты по адресу (CrowdSec) — запрет; отказывает всем — нет; «всем, кроме
        своих» — отказ всем. Раньше такая цепочка считалась отказом, и каждую минуту панель ставила своё правило над ней."""
        crowd = ["-N CROWDSEC_CHAIN", "-A CROWDSEC_CHAIN -m set --match-set crowdsec-blacklists-0 src -m comment --comment \"CrowdSec: a\" "
                 "-j DROP"]
        for extra, at in (
                (crowd, 2),
                (["-N CROWDSEC_CHAIN", "-N DEEP", "-A CROWDSEC_CHAIN -p tcp -j DEEP", "-A DEEP -s 192.0.2.1/32 -j REJECT"], 2),
                (["-N CROWDSEC_CHAIN", "-A CROWDSEC_CHAIN -s 10.0.0.0/8 -j RETURN", "-A CROWDSEC_CHAIN -j DROP"], 1),
                (["-N CROWDSEC_CHAIN", "-N DEEP", "-A CROWDSEC_CHAIN -s 192.0.2.1/32 -j DROP", "-A CROWDSEC_CHAIN -j DEEP",
                  "-A DEEP -j REJECT"], 1),
                (["-N CROWDSEC_CHAIN", "-A CROWDSEC_CHAIN -p tcp -m tcp --dport 22 -j DROP"], 1),        # порта не касается
                ([], 1)):                                                           # не прочитана — считать отказом
            t = socksbox._fw_restore(S("-j CROWDSEC_CHAIN", "-i lo -j ACCEPT") + extra, WANT, 4777)
            self.assertIn(f"-I INPUT {at} ", t, extra)
        self.assertIsNone(socksbox._fw_restore(S("-j CROWDSEC_CHAIN", *ours()) + crowd, WANT, 4777))
        self.assertIn("-I INPUT 2 ", socksbox._fw_restore(S(*ours(), "-j CROWDSEC_CHAIN") + crowd, WANT, 4777))
        # пустая цепочка никому не отказывает: дальше неё смотреть можно
        self.assertIn("-I INPUT 3 ", socksbox._fw_restore(S("-j EMPTY", BAN) + ["-N EMPTY"], WANT, 4777))

    def test_in_place_is_left_alone(self):
        o = ours()
        for rules in (o, [BAN, *o], [*UFW[:2], *o, *UFW[2:]], ["-p tcp -m multiport --dports 22 -j f2b-sshd", *o],
                      ["-i tailscale0 -j ACCEPT", *o, "-j DROP"], ["-i lo -j ACCEPT", *o]):
            self.assertIsNone(self.at(*rules), rules)

    def test_moved_when_the_place_is_wrong(self):
        """Запрет поставили ниже наших, ufw включили после панели, наши оказались за отказом всем — переставить: прежние прочь
        и новые на место одной транзакцией."""
        o = ours()
        for rules, at in (([*o, BAN], 2), ([*o, *UFW], 3), (["-j DROP", *o], 1), ([o[0], BAN, o[1]], 2), ([o[0]], 1),
                          ([o[1], o[0]], 1), ([*o, o[0]], 1)):
            self.assertEqual(self.at(*rules), at, rules)
            t = socksbox._fw_restore(S(*rules), WANT, 4777).splitlines()
            self.assertEqual([x for x in t if x.startswith("-D ")], [f"-D INPUT {r}" for r in rules if "awgr-socks" in r])

    def test_old_port_and_set_go(self):
        t = socksbox._fw_restore(S(BAN, *ours(7400)), WANT, 4777)
        self.assertEqual(t.count("-D INPUT"), 2)
        self.assertIn("--dport 7400", t)
        self.assertNotIn("-D INPUT -s 198", t)                                # чужое — никогда

    def test_a_person_rule_with_odd_quotes(self):
        self.assertEqual(self.at('-s 192.0.2.1/32 -m comment --comment "it\'s \\"bad\\"" -j DROP'), 2)
        self.assertEqual(self.at("-s 192.0.2.1/32 -m comment --comment it's -j DROP"), 2)


@unittest.skipUnless(ROOT_ONLY, "real iptables in a namespace of its own: root")
class PlaceRealTest(unittest.TestCase):
    """Настоящие iptables и ip6tables (оба вида — nft и legacy, где есть) в своём сетевом пространстве: смена порта, запрет,
    ufw — и ни одного мига без правила (одна транзакция)."""

    def setUp(self):
        self.ns = subprocess.Popen(["unshare", "-n", "sleep", "300"])
        self.addCleanup(self.ns.wait)
        self.addCleanup(self.ns.kill)
        for _ in range(100):
            if os.readlink(f"/proc/{self.ns.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                break
            time.sleep(0.05)
        self.path = os.environ["PATH"]
        p = mock.patch.object(socksbox, "_nft_host")
        p.start()
        self.addCleanup(p.stop)

    def native(self, cmd, check=False, timeout=30):
        return subprocess.run(["nsenter", "-t", str(self.ns.pid), "-n", "--", *cmd], capture_output=True, text=True,
                              timeout=timeout, env={**os.environ, "PATH": self.path})

    def rules(self, tool="iptables"):
        out = self.native([tool, "-S", "INPUT"]).stdout.splitlines()
        return ["OURS" if "awgr-socks-" in x else x.removeprefix("-A INPUT ") for x in out if x.startswith("-A")]

    def test_real(self):
        kinds = [k for k in ("nft", "legacy") if shutil.which(f"iptables-{k}-restore")]
        for kind in kinds or [""]:
            with self.subTest(kind):
                d = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, d)
                for t in ("iptables", "ip6tables") if kind else ():
                    for tail in ("", "-restore"):
                        os.symlink(shutil.which(f"{t}-{kind}{tail}"), os.path.join(d, t + tail))
                self.path = f"{d}:{os.environ['PATH']}"
                self.run_one()

    def run_one(self):
        sync = lambda port, acc: socksbox.fw_sync(port, acc, native=self.native)  # noqa: E731
        sh = lambda x: self.native(["sh", "-c", x])  # noqa: E731
        six = self.native(["ip6tables", "-S", "INPUT"]).returncode == 0         # legacy без IPv6 в ядре (песочница) — нет
        self.assertEqual(len(sync(7346, BOTH)), 2 + six)
        self.assertEqual((self.rules(), self.rules("ip6tables")), (["OURS"] * 2, ["OURS"] * 2 * six))
        self.assertEqual(len(sync(7346, BOTH)), 1)                              # то же — ничего не меняется
        sh("iptables -A INPUT -p tcp --dport 7346 -j ACCEPT; iptables -I INPUT -s 198.51.100.7 -j DROP; "
           "iptables -A INPUT -s 198.51.100.9 -j DROP")
        sync(7346, BOTH)
        self.assertEqual(self.rules()[0], "-s 198.51.100.7/32 -j DROP")
        self.assertEqual(self.rules()[-2:], ["OURS"] * 2)                       # и после запрета, поставленного ниже
        sync(7400, LOCAL)                                                       # новый порт и набор — запрет всё равно раньше
        self.assertEqual(self.rules().count("OURS"), 10)
        self.assertEqual(self.rules()[0], "-s 198.51.100.7/32 -j DROP")
        self.assertNotIn("awgr-socks-7346", self.native(["iptables", "-S", "INPUT"]).stdout)
        sh("iptables -F INPUT; for t in iptables:ufw ip6tables:ufw6; do T=${t%:*}; U=${t#*:}; for c in before-logging-input "
           "before-input after-input; do $T -N $U-$c; $T -A INPUT -j $U-$c; done; done")
        sync(7400, BOTH)
        for t, u in (("iptables", "ufw"), ("ip6tables", "ufw6"))[:1 + six]:
            self.assertEqual(self.rules(t), [f"-j {u}-before-logging-input", f"-j {u}-before-input", "OURS", "OURS",
                                             f"-j {u}-after-input"])
        # цепочка с одними запретами (CrowdSec) — раньше наших и после проверки раз в минуту
        sh("iptables -F INPUT; iptables -N CROWDSEC_CHAIN; iptables -A CROWDSEC_CHAIN -s 198.51.100.7 -j DROP; "
           "iptables -I INPUT -j CROWDSEC_CHAIN")
        for _ in range(2):
            sync(7400, BOTH)
            self.assertEqual(self.rules(), ["-j CROWDSEC_CHAIN", "OURS", "OURS"])
        sh("iptables -F INPUT; iptables -A INPUT -p tcp --dport 7400 -j ACCEPT")          # сброс правил — всё снова
        sync(7400, BOTH)
        with mock.patch.object(system, "run", return_value=tr.cp(rc=1)):
            self.assertEqual(socksbox.fw_drop(native=self.native), ["the SOCKS5 port's INPUT rules are removed"])
        self.assertEqual(self.rules(), ["-p tcp -m tcp --dport 7400 -j ACCEPT"])        # правило человека
        sh("for T in iptables ip6tables; do $T -F; $T -X; done")


class RefusedTest(unittest.TestCase):
    """Ч3б.04: правило INPUT не встало — строка об этом (её читает проход); IPv6 — только где он есть в ядре."""

    def sync(self, read, rc=1, err="line 4: RULE_INSERT failed"):
        seen = []

        def native(cmd, **kw):
            seen.append(cmd[-1])
            return tr.cp(read) if len(seen) == 1 else subprocess.CompletedProcess(cmd, rc, err, "")
        with mock.patch.object(socksbox, "_nft_host"):
            return socksbox.fw_sync(4777, BOTH, native=native), seen

    def test_refused(self):
        done, seen = self.sync("AWGR_FW iptables\n-P INPUT DROP\n")
        self.assertEqual(done[-1], socksbox.FW_FAILED + "iptables: line 4: RULE_INSERT failed")
        self.assertIn("iptables-restore -w 5 -n", seen[1])
        # и прочитать не вышло — тоже отказ: правила, может быть, нет
        done, seen = self.sync("AWGR_FW iptables\niptables v1.8.10: table `filter' is incompatible\nAWGR_FW_FAIL\n")
        self.assertEqual(done[-1], socksbox.FW_FAILED + "iptables: iptables v1.8.10: table `filter' is incompatible")
        self.assertEqual(len(seen), 1)

    def test_no_ipv6_is_not_a_failure(self):
        six = "AWGR_FW ip6tables\nip6tables: can't initialize: Address family not supported\nAWGR_FW_FAIL\n"
        self.assertFalse([x for x in self.sync(six)[0] if x.startswith(socksbox.FW_FAILED)])
        self.assertTrue([x for x in self.sync(six + "AWGR_FW v6\n")[0] if x.startswith(socksbox.FW_FAILED)])

    def test_no_iptables_at_all(self):
        done, seen = self.sync("")
        self.assertEqual((len(done), len(seen)), (1, 1))


# ============================================================================================ проход
class PassBase(unittest.TestCase):
    """Движок с подделкой файрвола и сокета управления; порт — настоящий (port_busy пробует сокеты)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.port = free_port()
        self.conf(self.port)
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(config, "DRY_RUN", False),
                  mock.patch.object(config, "SOCKS_HOST_DIR", self.d)):
            p.start()
            self.addCleanup(p.stop)
        self.e = tr.eng()
        self.e.stop_ev, self.e.wake = threading.Event(), threading.Event()
        self.addCleanup(self.e.stop_ev.set)
        self.addCleanup(mock.patch.stopall)
        self.sync = mock.patch.object(socksbox, "fw_sync", side_effect=lambda *a, **k: ["x"]).start()
        self.ok = mock.patch.object(socksbox, "fw_nft_ok", return_value=True).start()
        self.drop = mock.patch.object(socksbox, "fw_drop", return_value=[]).start()
        self.tcp = []                                   # порты программы входа
        self.ctl = mock.patch.object(socksbox, "control", side_effect=self.control).start()
        self.mute = False
        self.srv = mock.Mock(key="k", hd=self.d, pid=os.getpid())
        self.t = mock.Mock(kind="router", socks=self.srv, socks_net=NET)

    def conf(self, port):
        with open(os.path.join(self.d, socksbox.CONF_NAME), "w") as f:
            f.write(SCONF.replace("4777", str(port)))

    def control(self, hd, msg, fds=(), timeout=None):
        if self.mute:
            raise ConnectionRefusedError(111, "refused")
        if msg["op"] == "listen":
            self.tcp = [self.port]
        return {"tcp": list(self.tcp), "udp": list(self.tcp), "conf": socksbox.conf_sum(self.d)}

    def fw(self, acc=BOTH):
        self.e._socks_fw_ok = False                     # как в начале _sync_socks_input
        self.e._socks_fw(tr.st(socks={"on": True, "accept": acc}), self.d)
        return self.e._socks_fw_ok

    def hand(self):
        self.e._socks_guarded, self.e.ruleset = "k", f"… {NET} …"
        self.e._sync_socks_port(self.t)

    def keys(self):
        return keys_of(self.e.event)

    def taken(self, host="127.0.0.1"):
        """Порт держит другая программа."""
        s = socket.socket()
        s.bind((host, self.port))
        s.listen(1)
        self.addCleanup(s.close)
        return s


def free_port():
    import test_v127_socksbox as sb
    return sb.tr_free_port()


class BusyPortTest(PassBase):
    """Ч3б.05: порт прокси занят другой программой — панель её интернету не открывает."""

    def test_not_opened_and_back_when_free(self):
        other = self.taken()
        for _ in range(3):
            self.assertFalse(self.fw())
            self.hand()
        self.sync.assert_not_called()
        self.assertEqual(self.keys(), ["ev.socks_port_failed"])                # один раз
        self.assertIn("in use", self.e.event.call_args.args[1].p["error"])
        self.assertEqual(self.drop.call_count, 1)                                # правила прошлого запуска панели — прочь
        other.close()
        self.assertTrue(self.fw())                                               # освободился — сам
        self.hand()
        self.assertEqual((self.sync.call_count, self.tcp), (1, [self.port]))
        self.assertIsNone(self.e._socks_port_fail)

    def test_taken_while_the_program_was_down(self):
        """Правила уже стоят, программа упала, порт заняли раньше неё: узнаём при передаче — правила прочь."""
        self.assertTrue(self.fw())
        self.hand()
        self.tcp = []
        other = self.taken()
        self.assertTrue(self.fw())
        self.hand()
        self.assertEqual((self.drop.call_count, self.e._socks_fw_ok, self.keys()), (1, False, ["ev.socks_port_failed"]))
        self.assertFalse(self.fw())
        self.assertEqual(self.sync.call_count, 1)
        other.close()
        self.assertTrue(self.fw())

    def test_silence_is_not_busy(self):
        """Программа порт взяла, а ответить не успела (или зависла): правила на месте — прокси живым пользователям не закрыть."""
        self.assertTrue(self.fw())
        with mock.patch.object(socksbox, "hand_port", side_effect=TimeoutError("no answer")):
            self.hand()
        self.drop.assert_not_called()
        self.assertTrue(self.e._socks_fw_ok)
        self.assertEqual(self.keys(), ["ev.socks_port_failed"])

    def test_after_a_panel_restart_the_port_is_ours(self):
        """Порт держит сама программа входа: «занят» — не чужой."""
        self.taken("0.0.0.0")
        self.tcp = [self.port]
        self.assertTrue(self.fw())
        self.assertEqual(self.keys(), [])

    def test_unknown_holder_waits(self):
        """Порт занят, программа входа ещё не отвечает (загрузка сервера): кто держит — не знаем. Новых правил не ставить,
        стоящие не трогать; галочки сменили при стоящих — закрывающее ставится и тогда."""
        self.taken("0.0.0.0")
        self.mute = True
        self.assertFalse(self.fw())
        self.sync.assert_not_called()
        self.drop.assert_not_called()
        self.e._socks_fw_key = (self.port, True, True, ())
        self.assertTrue(self.fw(LOCAL))
        self.sync.assert_called_once()

    def test_hand_port_tells_them_apart(self):
        with mock.patch.object(socksbox, "control", side_effect=TimeoutError("x")), self.assertRaises(OSError) as c:
            socksbox.hand_port(self.d, self.port)
        self.assertNotIsInstance(c.exception, socksbox.PortBusy)
        self.taken()
        self.assertRaises(socksbox.PortBusy, socksbox.hand_port, self.d, self.port)
        self.assertFalse(socksbox.port_free(self.port))

    def test_no_sockets_left_is_not_busy(self):
        """Панель не смогла открыть сокет сама (кончились дескрипторы): порт не чужой — файрвол стоит, прокси не закрыт."""
        self.assertTrue(self.fw())
        with mock.patch("app.socksinput.listen_sockets", side_effect=OSError(errno.EMFILE, "Too many open files")):
            self.assertNotIsInstance(socksbox.port_busy(self.port), socksbox.PortBusy)
            self.hand()
            self.assertTrue(self.e._socks_fw_ok)
            self.drop.assert_not_called()
            self.e._socks_fw_key = None
            self.assertTrue(self.fw())
        self.assertEqual(self.keys(), ["ev.socks_port_failed"])

    def input_pass(self, ensure, **kw):
        with mock.patch.object(socksbox, "ensure", side_effect=ensure), \
                mock.patch("app.wginput.target_subnet", return_value=None):
            self.e._sync_socks_input(kw.get("t") or tr.FakeRouter(tr.FakeSrv(own=True)), tr.st(socks={"on": True}))

    def test_no_rules_without_the_input(self):
        """Контейнер входа не запустился: порт снаружи открыт ни для кого — займёт его другая программа."""
        self.input_pass(lambda *a, **k: (None, NET, []))
        self.sync.assert_not_called()
        self.assertEqual(self.drop.call_count, 1)
        self.input_pass(lambda *a, **k: (self.srv, NET, []))
        self.assertEqual(self.sync.call_count, 1)
        gone = subprocess.Popen(["true"])
        gone.wait()
        self.e._socks_last.pid = gone.pid                                       # и прежнего процесса нет
        self.input_pass(mock.Mock(side_effect=system.SysError(Msg("sys.socks_no_image", image="x"))))
        self.assertEqual((self.drop.call_count, self.e._socks_fw_key), (2, None))

    def test_docker_silent_input_alive(self):
        """Docker не ответил, а вход жив: это не «SOCKS5 не работает» — ни события, ни закрытого порта; проход идёт с ним."""
        for e in (TimeoutError("timed out"), ConnectionRefusedError(), http.client.BadStatusLine("")):
            self.e._socks_last, self.e._socks_fw_key = self.srv, None
            t = tr.FakeRouter(tr.FakeSrv(own=True))
            self.input_pass(mock.Mock(side_effect=e), t=t)
            self.assertIs(t.socks, self.srv)
            self.assertEqual((t.socks_net, self.e._socks_fw_ok), (NET, True))
        self.assertEqual(self.keys(), [])
        self.drop.assert_not_called()

    def test_docker_silent_input_alive_on_the_host(self):
        """То же в режиме хоста: до этого места молчание Docker доходит именно там (Я13б.15)."""
        for e in (TimeoutError("timed out"), ConnectionRefusedError(), http.client.BadStatusLine("")):
            self.e._socks_last, self.e._socks_fw_key = self.srv, None
            t = system.HostTarget("awg0")
            with mock.patch.object(system, "_client_net", return_value="10.8.1.0/24"), mock.patch.object(type(self.e), "_wg_busy", return_value=[]), \
                    mock.patch.object(system, "awg_place", return_value="10.8.1.0/24"), mock.patch.object(type(self.e), "_socks_clash", return_value=False), \
                    mock.patch.object(socksbox, "cable_now", return_value=None):
                ensure = mock.Mock(side_effect=e)
                self.input_pass(ensure, t=t)
            ensure.assert_called_once()                                 # отказал именно Docker, а не команда до него
            self.assertIs(getattr(t, "socks", None), self.srv)
            self.assertEqual((t.socks_net, self.e._socks_fw_ok), (NET, True))
        self.assertEqual(self.keys(), [])
        self.drop.assert_not_called()

    def test_docker_silent_after_a_panel_restart(self):
        """Жив ли вход — не знаем: правила порта не трогать (закрыли бы работающий прокси), сказать."""
        self.input_pass(mock.Mock(side_effect=TimeoutError("timed out")))
        self.sync.assert_not_called()
        self.drop.assert_not_called()
        self.assertEqual(self.keys(), ["ev.socks_input_failed"])

    def test_disk_error_is_still_said(self):
        self.e._socks_last = self.srv
        self.input_pass(mock.Mock(side_effect=OSError(errno.ENOSPC, "No space left on device")))
        self.assertEqual(self.keys(), ["ev.socks_input_failed"])
        self.assertTrue(self.e._socks_fw_ok)

    def test_off_forgets_the_program(self):
        """Выключили и включили, а порт за это время заняли: «порт у нашей программы» — с прошлого раза — не считается."""
        self.assertTrue(self.fw())
        self.hand()
        with mock.patch.object(socksbox, "stop", return_value=True):
            self.e._sync_socks_input(tr.FakeRouter(tr.FakeSrv(own=True)), tr.st())
        self.tcp = []
        self.taken()
        self.assertFalse(self.fw())


class OldPortTest(PassBase):
    """Ч3б.08: порт отдан программе и сразу сменён — прежний под таблицей файрвола, пока программа его слушает."""

    def test_changed_right_after(self):
        first = self.port
        self.fw(LOCAL)
        self.hand()
        self.port = free_port()
        self.conf(self.port)
        self.fw(LOCAL)
        self.assertEqual(self.sync.call_args, mock.call(self.port, LOCAL, also=(first,)))

    def test_handed_without_an_answer(self):
        first = self.port
        self.fw(LOCAL)
        with mock.patch.object(socksbox, "hand_port", side_effect=TimeoutError("no answer")):
            self.hand()
        self.port = free_port()
        self.conf(self.port)
        self.fw(LOCAL)
        self.assertEqual(self.sync.call_args.kwargs, {"also": (first,)})


class FwSaidTest(PassBase):
    """Ч3б.04, Ч6.20: отказ правила INPUT — событие один раз, а порт отдаётся."""

    def test_refused_rule(self):
        self.sync.side_effect = lambda *a, **k: ["x", socksbox.FW_FAILED + "iptables: boom"]
        for _ in range(3):
            self.assertTrue(self.fw())
            self.e._socks_fw_at = 0
        self.hand()
        self.assertEqual(self.tcp, [self.port])
        self.assertEqual(self.keys(), ["ev.socks_fw_failed"])
        self.assertEqual(self.e.event.call_args.args[1].p, {"port": self.port, "error": "iptables: boom"})
        self.sync.side_effect = lambda *a, **k: ["x"]
        self.fw()
        self.e._socks_fw_at = 0
        self.sync.side_effect = lambda *a, **k: ["x", socksbox.FW_FAILED + "iptables: boom"]
        self.fw()
        self.assertEqual(len(self.keys()), 2)                                   # встало и отказало снова — снова вслух

    def test_again_every_minute(self):
        """Ч3б.09: правила INPUT сверяются и при тех же порте и галочках — раз в HOST_NAT_EVERY (`iptables -F`)."""
        from app import engine
        self.fw()
        self.fw()
        self.assertEqual(self.sync.call_count, 1)
        with mock.patch.object(engine_server, "clock", return_value=time.monotonic() + engine.HOST_NAT_EVERY + 1):
            self.fw()
        self.assertEqual(self.sync.call_count, 2)

    def test_failed_after_a_good_pass(self):
        """Ч3б.09: «файрвол стоит» — только этого прохода: не встал теперь — порт не отдаётся."""
        srv = lambda *a, **k: (self.srv, NET, [])  # noqa: E731
        bt = BusyPortTest.input_pass
        self.e._socks_fw_off()
        bt(self, srv)
        self.assertTrue(self.e._socks_fw_ok)
        self.ok.return_value = False                                              # таблицу стёрли, а новая не ставится
        self.sync.side_effect = system.SysError(Msg("err.bad_value"))
        bt(self, srv)
        self.hand()
        self.assertEqual((self.e._socks_fw_ok, self.tcp), (False, []))
        # что успело встать, выключатель уберёт — и когда до того он уже убирал (_socks_fw_checked)
        self.drop.reset_mock()
        with mock.patch.object(socksbox, "stop", return_value=True):
            self.e._sync_socks_input(tr.FakeRouter(tr.FakeSrv(own=True)), tr.st())
        self.assertEqual(self.drop.call_count, 1)


class SilentTest(PassBase):
    """Программа входа не отвечает: только что запущена — порт сразу, как ответит (Ч2а2.02); долго — событие (Ч3б.06)."""

    def test_the_pass_is_woken(self):
        """Ответила со второй попытки — проход разбужен; порт отдаёт он."""
        self.mute = True
        self.fw()
        self.hand()
        self.assertFalse(self.e.wake.is_set())
        self.mute = False
        self.assertTrue(self.e.wake.wait(5))
        self.hand()
        self.assertEqual((self.tcp, self.keys()), ([self.port], []))

    def test_one_thread_per_start(self):
        self.mute = True
        self.fw()
        with mock.patch.object(engine_server.threading, "Thread") as th:
            for key in ("k", "k", "k2", "k2"):
                self.srv.key = key
                self.e._socks_guarded, self.e.ruleset = key, NET
                self.e._sync_socks_port(self.t)
        self.assertEqual(th.call_count, 2)
        self.assertTrue(all(c.kwargs["daemon"] for c in th.call_args_list))

    def test_it_gives_up(self):
        """Не отвечает вовсе — ждущий поток кончается, проход он не будит."""
        self.mute = True
        with mock.patch.object(engine_server, "SOCKS_WAIT", 0.5):
            t0 = time.monotonic()
            self.e._socks_wait(self.d)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertFalse(self.e.wake.is_set())

    def test_said_once(self):
        self.mute = True
        self.fw()
        now = time.monotonic()
        with mock.patch.object(engine_server.threading, "Thread"):
            for dt, n in ((0, 0), (10, 0), (20, 0), (30, 1), (40, 1)):
                self.srv.key = f"k{dt}"                                          # контейнер падает по кругу — то же молчание
                with mock.patch.object(engine_server.time, "monotonic", return_value=now + dt):
                    self.e._socks_guarded, self.e.ruleset = self.srv.key, NET
                    self.e._sync_socks_port(self.t)
                self.assertEqual(len(self.keys()), n, dt)
            self.assertEqual(self.keys(), ["ev.socks_input_failed"])
            self.assertEqual(self.e.event.call_args.args[1].p["error"].key, "sys.socks_silent")
            self.mute, self.srv.key = False, "k"
            self.hand()                                                          # ответила — счёт заново
            self.assertIsNone(self.e._socks_mute)

    def test_docker_wakes_the_pass(self):
        """Контейнер входа запустился (упал, `docker restart`) — проход сразу, в обоих режимах."""
        for kind in ("router", "host"):
            e = tr.eng()
            e.wake, e.stop_ev, e.docker_started = threading.Event(), mock.Mock(), mock.Mock()
            e.stop_ev.is_set.side_effect = [False, True]
            e.target = mock.Mock(kind=kind)
            for name, woken in ((config.SOCKS_NAME, True), ("somebody-else", False)):
                e.wake.clear()
                e.stop_ev.is_set.side_effect = [False, True]
                with mock.patch.object(system, "docker_events", side_effect=lambda fn, name=name: fn(name)), \
                        mock.patch.object(system, "server_of", return_value=mock.Mock()):
                    e._docker_events()
                self.assertEqual(e.wake.is_set(), woken, (kind, name))


# ============================================================================================ Ч3б.06: запуск входа
class StartWaitsTest(unittest.TestCase):
    """Файла стража нет или nft не работает — вход ждёт и запускается сам, без выключателя."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.order = []

    def main(self, states, files):
        """states — что отвечает setup по очереди; files — после какой паузы файл появляется."""
        it, n = iter(states), [0]

        def sleep(s):
            self.assertEqual(s, socksstart.RETRY)
            n[0] += 1
            self.assertLess(n[0], 20)
            self.order.append("wait")
            if n[0] == files:
                with open(os.path.join(self.d, socksstart.GUARD), "w"):
                    pass
        with mock.patch.object(socksstart, "D", self.d), \
                mock.patch.object(socksstart, "setup", side_effect=lambda d: self.order.append("setup") or next(it)), \
                mock.patch.object(socksstart.time, "sleep", side_effect=sleep), \
                mock.patch.object(socksstart.signal, "signal") as sig, \
                mock.patch.object(socksstart, "drop_privileges", side_effect=lambda uid: self.order.append("drop")), \
                mock.patch.object(socksstart.os, "execv", side_effect=lambda *a: self.order.append("exec")):
            socksstart.main()
        return sig

    def test_the_file_appears(self):
        sig = self.main(["none", "guarded"], files=3)
        self.assertEqual(self.order, ["setup", "wait", "wait", "wait", "setup", "drop", "exec"])
        self.assertEqual(sig.call_args.args[0], socksstart.signal.SIGTERM)          # ждущего останавливает Docker

    def test_nft_works_again(self):
        with open(os.path.join(self.d, socksstart.GUARD), "w"):
            pass
        self.main(["broken", "broken", "closed"], files=0)
        self.assertEqual(self.order, ["setup", "wait", "setup", "wait", "setup", "drop", "exec"])

    def test_at_once_when_all_is_there(self):
        sig = self.main(["guarded"], files=0)
        self.assertEqual(self.order, ["setup", "drop", "exec"])
        sig.assert_not_called()


# ============================================================================================ Ч6.20: в Telegram
class SaidInTelegramTest(unittest.TestCase):
    FAILED = {"ev.socks_fw_failed": "socks_fw_failed", "ev.awg_on_failed": "server_start_failed", "ev.dns_failed": "dns_failed",
              "ev.sni_failed": "sni_failed", "ev.socks_input_failed": "socks_input_failed",
              "ev.socks_port_failed": "socks_input_failed"}

    def test_under_the_server_tick(self):
        for ev, text in self.FAILED.items():
            self.assertEqual(notify.ENGINE_EVENTS.get(ev), ("server", text), ev)
            for lang in notify.LANGS:
                self.assertTrue(notify.TEXTS[lang].get(text), (lang, text))

    def failed_start(self, mod, run, key, good):
        """Программа не запускается: попытка — раз в минуту, событие — одно; запустилась и снова не запускается — ещё одно."""
        e = Engine.__new__(Engine)
        e.event = mock.Mock()
        e._input_rule = mock.Mock()
        proc = mock.Mock()
        with mock.patch.object(mod.subprocess, "Popen", return_value=proc), mock.patch.object(mod.time, "sleep"):
            for rc, n in ((1, 1), (1, 1), (None, 1), (1, 2)):
                proc.poll.return_value = rc
                run(e)
                self.assertEqual(keys_of(e.event).count(key), n, rc)
                if rc is None:
                    good(e)

    def test_dns_once(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)

        def run(e):
            e.dns, e._dns_retry = None, 0
            e._run_dns(mock.Mock(key="k", pid=1), {"a": 1}, {}, {"listen": []})
        with mock.patch.object(engine_dns, "DNS_CONF", os.path.join(d, "dns.json")), \
                mock.patch.object(engine_dns, "LOG_DIR", d):
            self.failed_start(engine_dns, run, "ev.dns_failed", lambda e: self.assertIsNotNone(e.dns))


# ============================================================================================ Ч3б.09: чего не ловил ни один тест
class ProgramFileTest(unittest.TestCase):
    def test_no_empty_login_or_password(self):
        """Пользователь без пароля, без логина, с чужим адресом (ручная правка файла, чужая копия) программе не отдаётся: с
        пустым паролем она пустила бы кого угодно."""
        rows = [("good", "p" * 20, "10.8.3.2"), ("nopass", "", "10.8.3.3"), ("", "p" * 20, "10.8.3.4"),
                ("alien", "p" * 20, "10.8.9.5"), ("good", "q" * 20, "10.8.3.6")]
        sc = awgserver.parse(SCONF)
        for i, (login, pw, ip) in enumerate(rows):
            p = awgserver.Peer(f"{i}" * 43 + "=", "", f"{ip}/32")
            p.extra = [("Login", login), ("Password", pw)]
            sc.peers.append(p)
        nokeys = awgserver.Peer("x" * 43 + "=", "", "10.8.3.9/32")
        nokeys.extra = [("Login", "nokey")]
        sc.peers.append(nokeys)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with mock.patch.object(config, "HOST_ROOT", ""):
            got = socksbox.program_config(d, sc, ["10.8.3.1"])["users"]
        self.assertEqual({k: v["addr"] for k, v in got.items()}, {"good": "10.8.3.2"})

    def test_modes(self):
        """Файл с паролями — 0600 и после смены порта; папка входа — 0700, чужие права исправляются."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, socksbox.CONF_NAME)
        with open(path, "w") as f:
            f.write(SCONF)
        os.chmod(path, 0o644)
        os.chmod(d, 0o755)
        with mock.patch.object(config, "HOST_ROOT", ""):
            socksbox.set_server(d, port=4800)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            socksbox.ensure_run(d)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)


class EventsTest(s2.Base):
    def test_no_password_in_events(self):
        """Пароль — ни в журнале панели, ни в Telegram: события — только имя и логин."""
        with mock.patch.object(self.e, "event") as ev:
            pk = self.add("phone")
            new = self.e.srv.socks_password(pk)["password"]
            own = self.e.srv.socks_password(pk, "Own-password#1")["password"]
            self.e.srv.socks_login(pk, "second")
            self.e.srv.update_client(pk, enabled=False)
        first = len(ev.call_args_list)
        self.assertGreaterEqual(first, 5)
        text = " ".join(f"{c.args[1].key} {c.args[1].p}" for c in ev.call_args_list)
        for pw in (new, own):
            self.assertNotIn(pw, text)


# ============================================================================================ строка под «Состоянием»
class HintTest(unittest.TestCase):
    """Ч3б.04: «Состояние» — «работает», а порт закрыт файрволом, которого панель не видит: какой порт открыть — строкой у
    включённого входа, открытого «Из интернета»."""

    def hint(self, sx=None, proto="socks"):
        import test_v127_p4b as p4b
        out = p4b.page("return viewServer();", sx, proto=proto)
        return 'srv.socks_port_hint{"port":4777,' in out

    def test_when(self):
        self.assertTrue(self.hint())
        self.assertFalse(self.hint({"on": False}))
        self.assertFalse(self.hint({"accept": LOCAL}))                           # порт снаружи и должен молчать
        self.assertFalse(self.hint({"port": None}))
        self.assertFalse(self.hint({"listening": False}))                        # «не работает» файрволом не лечится
        self.assertFalse(self.hint({"running": False}))
        self.assertFalse(self.hint(proto="wg"))
        self.assertFalse(self.hint(proto="awg"))

    def test_under_the_state(self):
        import test_v127_p4b as p4b
        out = p4b.page("return viewServer();")
        self.assertLess(out.index("srv.socks_fails"), out.index("srv.socks_port_hint"))
        self.assertLess(out.index("srv.socks_port_hint"), out.index('id="s-port"'))


_FW = {}


def setUpModule():
    """Файрвол порта — подделкой во всём модуле (как в test_v127_socksbox): настоящий nsenter в хост от root поменял бы файрвол
    самой машины тестов. Настоящие iptables — только PlaceRealTest, в своём сетевом пространстве."""
    _FW["_host_native"] = socksbox._host_native
    socksbox._host_native = lambda: (lambda cmd, **kw: tr.cp())


def tearDownModule():
    socksbox._host_native = _FW.pop("_host_native")


if __name__ == "__main__":
    unittest.main()
