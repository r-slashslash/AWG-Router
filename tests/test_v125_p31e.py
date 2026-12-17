"""1.25.0, исправления по проверке исправлений П31 (коды находок — Е): предел ждущих одного запроса (Е3) и тесты на пробелы,
которые нашла проверка (раздел 7 её отчёта: поломки E6/E7, E32, E3, E33, E14). Каждый класс падает на c934013 (до этих
исправлений) или на поломке, которую он охраняет (сказано в самом тесте). Повтор к запасному (Е1), строка «Запасной DNS
тоже не отвечает» (Е6) и набор «фильтра по DNS» (Е2, E24, E27) убраны в 1.27.0 (этап 2.3, часть 2) — с ними и их тесты.
python3 -m unittest tests.test_v125_p31e"""
import asyncio
import gc
import os
import ssl
import sys
import tempfile
import time
import unittest
import warnings
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import dnsproxy  # noqa: E402
from tests.test_v115 import a_reply, q_msg  # noqa: E402
from tests.test_v125_p31 import FB, FB2, SHARED, Net, ask, proxy, run, who  # noqa: E402
from tests.test_v125_p31d import DelayNet, conf_proxy, do_query, reload, resolve  # noqa: E402


# ------------------------------------------------------------------ Д1 после Е1
class RepeatsJoinTest(unittest.TestCase):
    """Охрана Д1: серверы молчат — повторы запроса другими клиентами ждут первый (к серверу один запрос), все получают
    SERVFAIL. Е1 (повтор — к запасному) ушёл вместе с запасным DNS."""

    def test_repeats_join(self):
        net = Net()
        net.mode["1.1.1.1"] = "freeze"
        p = proxy(net)

        async def go():
            tasks = []
            for i in range(4):
                tasks.append(asyncio.ensure_future(ask(p, "x.example", f"10.8.1.{20 + i}")))
                await asyncio.sleep(0.05)
            return await asyncio.gather(*tasks)
        self.assertEqual([w for w, _ in run(go)], ["SF"] * 4)
        self.assertEqual(len([x for x in net.seen if x[3] == "x.example."]), 1)


# ------------------------------------------------------------------ Е3, E32
class WaitersLimitTest(unittest.TestCase):
    """Е3: ждущих одного запроса в пути — не больше JOIN_MAX, всех таких вместе — не больше JOIN_ALL; лишний сразу
    получает SERVFAIL (поток тысяч одинаковых запросов копил память без предела: 35 → 191–218 МБ за 30 с). E32: разных
    запросов к серверам одновременно — не больше MAX_INFLIGHT."""

    def test_join_max_plus_one(self):
        net = DelayNet()
        net.delay["same.example."] = 0.2
        p = proxy(net)

        async def go():
            tasks = [asyncio.ensure_future(resolve(p, q_msg("same.example", qid=i % 65536)))
                     for i in range(dnsproxy.JOIN_MAX + 1)]
            await asyncio.sleep(0.05)
            t0 = time.monotonic()
            extra = await resolve(p, q_msg("same.example", qid=7))
            dt = time.monotonic() - t0
            return await asyncio.gather(*tasks), extra, dt
        outs, extra, dt = run(go)
        self.assertEqual(dnsproxy.JOIN_MAX, 1024)
        self.assertEqual({who(r) for r in outs}, {"shared"})        # первый и 1024 ждущих — ответ сервера
        self.assertEqual(who(extra), "SF")
        self.assertLess(dt, 0.05)                                  # сразу, а не через 0,2 с
        self.assertEqual(p.stats.get("join_full"), 1)
        self.assertEqual(len([x for x in net.seen if x[3] == "same.example."]), 1)
        self.assertEqual((p.followers, p.joins), (0, {}))         # счёт ждущих вернулся к нулю

    def test_join_all(self):
        net = DelayNet()
        for i in range(3):
            net.delay[f"n{i}.example."] = 0.2
        p = proxy(net)

        async def go():
            tasks = [asyncio.ensure_future(resolve(p, q_msg(f"n{i % 3}.example", qid=i))) for i in range(9)]
            await asyncio.sleep(0.05)                              # 3 первых и 6 ждущих
            extra = await resolve(p, q_msg("n0.example", qid=99))
            outs = await asyncio.gather(*tasks)
            after = await resolve(p, q_msg("n0.example", qid=98))  # ждущих больше нет — снова как обычно
            return outs, extra, after
        with mock.patch.object(dnsproxy, "JOIN_ALL", 6, create=True):
            outs, extra, after = run(go)
        self.assertEqual({who(r) for r in outs}, {"shared"})
        self.assertEqual(who(extra), "SF")
        self.assertEqual(who(after), "shared")
        self.assertEqual((p.followers, p.joins), (0, {}))

    def test_max_inflight_513th(self):
        """E32: 512 разных имён в пути — 513-е сразу SERVFAIL, остальные отвечены (теста на этот предел не было совсем)."""
        net = DelayNet()
        n = dnsproxy.MAX_INFLIGHT
        for i in range(n + 1):
            net.delay[f"n{i}.example."] = 0.25
        p = proxy(net)

        async def go():
            # у каждого имени свой клиент: у одного — не больше PER_CLIENT у серверов сразу (Ч1а.05)
            tasks = [asyncio.ensure_future(resolve(p, q_msg(f"n{i}.example", qid=i), f"10.8.{i // 200 + 1}.{i % 200 + 2}"))
                     for i in range(n)]
            await asyncio.sleep(0.05)
            t0 = time.monotonic()
            extra = await resolve(p, q_msg(f"n{n}.example"))
            dt = time.monotonic() - t0
            return await asyncio.gather(*tasks), extra, dt
        outs, extra, dt = run(go)
        self.assertEqual(n, 512)
        self.assertEqual({who(r) for r in outs}, {"shared"})
        self.assertEqual(who(extra), "SF")
        self.assertLess(dt, 0.05)
        self.assertEqual(p.inflight, 0)


# ------------------------------------------------------------------ пробелы тестов (раздел 7 отчёта проверки Е)
class CacheProfilesTest(unittest.TestCase):
    """E6 / E7: три профиля запроса — без EDNS (Windows, macOS, glibc), EDNS без DO (systemd-resolved), EDNS + DO
    (проверка DNSSEC) — три запроса к серверу и в кэше, и в объединении: CacheFlagsTest сравнивал только «без EDNS» с
    «EDNS + DO», и второй флаг закрывал поломку первого."""

    def _enc(self, seen):
        async def enc(msg, server, mark, mode):
            q = dnsproxy.parse_query(msg)
            seen.append((q["name"], q["edns"], q["do"]))
            await asyncio.sleep(0.05)
            return a_reply(msg, [FB if q["do"] else FB2 if q["edns"] else SHARED])
        return enc

    def profiles(self, name):
        return [q_msg(name, qid=1), q_msg(name, qid=2, edns=1232), do_query(name, 3)]

    def test_cache(self):
        p, seen = proxy(Net()), []
        p._enc = self._enc(seen)

        async def go():
            return [who(await resolve(p, m)) for m in self.profiles("sig.example") + self.profiles("sig.example")]
        self.assertEqual(run(go), ["shared", "fb2", "fb"] * 2)
        self.assertEqual(len(seen), 3)
        self.assertEqual(p.stats["cached"], 3)

    def test_joined(self):
        p, seen = proxy(Net()), []
        p._enc = self._enc(seen)

        async def go():
            return [who(r) for r in await asyncio.gather(*[resolve(p, m) for m in self.profiles("j.example")])]
        self.assertEqual(run(go), ["shared", "fb2", "fb"])
        self.assertEqual(len(seen), 3)
        self.assertFalse(p.stats.get("joined"))


class OwnDnsApartTest(unittest.TestCase):
    """E3: свой DNS правила — в ключе объединения. Одно имя сразу от клиента, у которого в правиле свой DNS, и от
    клиента без него (тот же путь) — два запроса к разным серверам, у каждого свой ответ."""

    def test_two_servers(self):
        net = DelayNet()
        net.delay["www.youtube.com."] = 0.1
        net.answer["9.9.9.9"] = FB2
        p = proxy(net)
        direct = {"mark": 0, "tcp": False}
        p.dom["policies"] = {"p_global": [[["l1"], direct]], "p_own": [[["l1"], direct, ["9.9.9.9"], False]]}
        p.dom["clients"] = {"10.8.1.8": "p_own"}

        async def go():
            return await asyncio.gather(resolve(p, q_msg("www.youtube.com", qid=1)),
                                        resolve(p, q_msg("www.youtube.com", qid=2), "10.8.1.8"))
        plain, own = run(go)
        self.assertEqual((who(plain), who(own)), ("shared", "fb2"))
        self.assertEqual(sorted(x[1] for x in net.seen if x[3] == "www.youtube.com."), ["1.1.1.1", "9.9.9.9"])


class SighupTaskKeptTest(unittest.TestCase):
    """E14: запрос, начатый до SIGHUP, кончился — он не снимает из объединения такой же запрос, начатый после: следующий
    повтор присоединяется к нему (к серверу — два запроса, а не три)."""

    def test_old_end_keeps_the_new(self):
        net = Net()
        p = proxy(net)

        async def enc(msg, server, mark, mode):
            net.seen.append((mode, server, mark, dnsproxy.read_name(msg, 12)))
            await asyncio.sleep(0.2)
            return a_reply(msg, [SHARED], ttl=0)                  # TTL 0 — не в кэш: третий спрашивает не из кэша
        p._enc = enc

        async def go():
            r1 = asyncio.ensure_future(resolve(p, q_msg("same.example", qid=1)))
            await asyncio.sleep(0.05)
            reload(p)                                             # SIGHUP: те же настройки
            await asyncio.sleep(0.05)
            r2 = asyncio.ensure_future(resolve(p, q_msg("same.example", qid=2)))   # своя задача, до 0,3 с
            await r1                                              # первая кончилась в 0,2 с
            await asyncio.sleep(0.03)
            r3 = await resolve(p, q_msg("same.example", qid=3))
            return await r2, r3
        outs = run(go)
        self.assertEqual([who(r) for r in outs], ["shared", "shared"])
        self.assertEqual(len([x for x in net.seen if x[3] == "same.example."]), 2)
        self.assertEqual(p.stats.get("joined"), 1)


class PrefaceCancelTest(unittest.TestCase):
    """E33: отмена во время начала HTTP/2 (drain() после H2_PREFACE) закрывает соединение через транспорт — номер
    дескриптора возвращается, а не остаётся занятым брошенным транспортом. Настоящий TLS с ALPN h2."""

    @classmethod
    def setUpClass(cls):
        from tests.test_doh_http import cert
        cls.d = tempfile.mkdtemp()
        cls.crt, cls.key = cert(cls.d, "dns.test", ips=("127.0.0.1",))

    def test_fd_returns(self):
        def nfds():
            return len(os.listdir("/proc/self/fd"))

        async def go():
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(self.crt, self.key)
            sctx.set_alpn_protocols(["h2"])

            async def handler(r, w):
                try:
                    while await r.read(65536):
                        pass
                except (ConnectionError, ssl.SSLError):
                    pass
                w.close()
            srv = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=sctx)
            port = srv.sockets[0].getsockname()[1]
            p = conf_proxy(upstreams=["127.0.0.1"], upstream_port=port, ca_file=self.crt, encrypt="doh")
            base = nfds()
            target = {}
            orig = asyncio.StreamWriter.drain

            async def hooked(w):
                t = target.pop("task", None)
                if t is not None:
                    t.cancel()
                    await asyncio.sleep(0)                        # отмена приходит внутри drain(), как под нагрузкой
                return await orig(w)
            with mock.patch.object(asyncio.StreamWriter, "drain", hooked):
                task = asyncio.ensure_future(p._enc(q_msg("a.example"), "127.0.0.1", 0, "doh"))
                target["task"] = task
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(target, {})                          # отмена правда пришлась на drain() начала HTTP/2
            for _ in range(40):
                await asyncio.sleep(0.05)
                if nfds() <= base:
                    break
            left = nfds() - base
            for pl in p.pools.values():
                pl.close()
            srv.close()
            await srv.wait_closed()
            return left
        # брошенное соединение Python закрывает сам, когда удаляет StreamWriter, — с предупреждением «unclosed»: так
        # поломка видна сразу, а не через счёт дескрипторов
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always", ResourceWarning)
            left = asyncio.run(go())
            gc.collect()
        self.assertLessEqual(left, 0)
        self.assertEqual([str(w.message) for w in seen if "StreamWriter" in str(w.message)], [])


if __name__ == "__main__":
    unittest.main()
