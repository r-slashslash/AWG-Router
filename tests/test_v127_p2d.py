"""Этап 2.3, часть 2г (1.27.0): стенды DNS на окончательном коде — что из них стало тестом.

Пул соединений к серверу DNS (dnsproxy.Pool): по одному запросу на соединение, поэтому DNS на сервере успевает к одному
серверу одним путём около POOL_SIZE / задержку новых имён в секунду. С 4 соединениями стенд с настоящими серверами из
России (1 vCPU) видел: Quad9 по DoH (~130 мс) — уже 50 новых имён в секунду отвечались за 2,5 с (вторая попытка, когда
устройство повторило) и занимали треть процессора, 100 — почти половина без ответа; Google по DoT — 100 имён за 4 с. С 16 —
за 0,1 с, все с ответом. Здесь — что запросы к одному серверу идут сразу, не в очереди за четырьмя, и что соединения
открываются по нужде (при малой нагрузке их по-прежнему одно-два)."""
import asyncio
import os
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import dnsproxy  # noqa: E402


class FakeConn:
    reusable, used = True, 0.0

    def __init__(self):
        self.reader = type("R", (), {"at_eof": lambda s: False})()

    def close(self):
        pass


def pool_run(n, gap=0.0, hold=0.05, clients=40):
    """n запросов от clients клиентов через один настоящий Pool (gap — пауза между ними; hold — сколько сервер держит запрос) →
    (сколько шло одновременно наибольшее, сколько соединений открыто)."""
    async def go():
        opened, busy = [], [0, 0]

        async def open_fn():
            c = FakeConn()
            opened.append(c)
            return c
        pool = dnsproxy.Pool(open_fn)

        async def fn(conn):
            busy[0] += 1
            busy[1] = max(busy[1], busy[0])
            await asyncio.sleep(hold)
            busy[0] -= 1
            return b"ok"
        async def one(i):
            dnsproxy._REC.set(dnsproxy.Asking(f"10.8.1.{i % clients + 2}"))     # чьё имя: места — по клиентам (Ч1а.05)
            await pool.run(fn)
        tasks = []
        for i in range(n):
            tasks.append(asyncio.ensure_future(one(i)))
            if gap:
                await asyncio.sleep(gap)
        await asyncio.gather(*tasks)
        return busy[1], len(opened)
    return asyncio.run(go())


class PoolWidthTest(unittest.TestCase):
    def test_sixteen_queries_to_one_server_at_once(self):
        """40 запросов сразу: идут по 16 (с 4 соединениями — по 4: 40 имён ждали бы друг друга 10 кругов задержки)."""
        peak, opened = pool_run(40)
        self.assertEqual(peak, 16)
        self.assertEqual(opened, 16)
        # один клиент — до 12: последняя четверть мест — не тому, у кого 8 уже есть (Ч1а.05)
        self.assertEqual(pool_run(40, clients=1), (12, 12))

    def test_connections_only_as_needed(self):
        """Запросы по одному — одно соединение, сколько бы их ни было: пул не открывает 16 зря."""
        peak, opened = pool_run(10, gap=0.06, hold=0.02)
        self.assertEqual((peak, opened), (1, 1))


if __name__ == "__main__":
    unittest.main()
