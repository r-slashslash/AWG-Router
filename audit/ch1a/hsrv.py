"""Сайт для замера посредника: HTTP/1.0, 2 КБ в ответ; «GET /long» — поток 20 с.   hsrv.py <адрес> <порт>"""
import asyncio
import sys


async def h(r, w):
    try:
        q = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 20)
        w.write(b"HTTP/1.0 200 OK\r\n\r\n" + b"x" * 2048)
        if b"/long" in q:
            for _ in range(100):
                w.write(b"y" * 4096)
                await w.drain()
                await asyncio.sleep(0.2)
        await w.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    w.close()


async def main():
    s = await asyncio.start_server(h, sys.argv[1], int(sys.argv[2]), backlog=1024)
    await s.serve_forever()
asyncio.run(main())
