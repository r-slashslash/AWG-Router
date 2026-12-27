"""Загрузка по HTTP/3 (aioquic) N секунд: каждую секунду — сколько пришло и жива ли; оборвалась — новое соединение, и кто ответил."""
import asyncio, json, ssl, sys, time
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
name, ip, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
class P(QuicConnectionProtocol):
    def __init__(s, *a, **k): super().__init__(*a, **k); s.h = H3Connection(s._quic); s.n = 0; s.body = b""
    def quic_event_received(s, e):
        for x in s.h.handle_event(e):
            if isinstance(x, DataReceived):
                s.n += len(x.data); s.body = (s.body + x.data)[:2000]
    def get(s, path):
        i = s._quic.get_next_available_stream_id(); s.h.send_headers(i, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", name.encode()), (b":path", path.encode())], end_stream=True); s.transmit()
async def one(path, t):
    c = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=name, verify_mode=ssl.CERT_NONE, idle_timeout=3.0)
    async with connect(ip, 443, configuration=c, create_protocol=P) as p:
        p.get(path); last = 0; end = time.time() + t
        while time.time() < end:
            await asyncio.sleep(1 if t > 1 else .3)
            if t > 1: print(f"{time.time() % 1000:.1f}: +{(p.n - last) // 1024} КБ", flush=True); last = p.n
        return p.body
async def main():
    print("кто:", (await asyncio.wait_for(one("/who", .6), 8)).decode()[:120], flush=True)
    try: await one("/big?4000", secs)
    except Exception as e: print("загрузка кончилась:", type(e).__name__, flush=True)
    try: print("новое:", (await asyncio.wait_for(one("/who", .6), 8)).decode()[:120], flush=True)
    except Exception as e: print("новое: НЕ ОТКРЫЛОСЬ", type(e).__name__, flush=True)
asyncio.run(main())
