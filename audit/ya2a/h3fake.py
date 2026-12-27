"""Программа обхода блокировок на устройстве клиента (nfqws, winws): перед первым пакетом HTTP/3 с того же порта уходят поддельные. h3fake.py <имя> <адрес> <вид> [имя подделки]
вид: none | zeros16 | zeros620 | hello (настоящий Initial с чужим именем, шесть раз)."""
import asyncio, ssl, sys
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
name, ip, kind, other = (sys.argv + ["b.test"])[1:5]
conf = lambda n: QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=n, verify_mode=ssl.CERT_NONE, idle_timeout=4.0)
def fakes(addr):
    if kind == "zeros16": return [bytes(16)] * 6
    if kind == "zeros620": return [bytes(620)] * 6
    if kind == "hello":
        q = QuicConnection(configuration=conf(other)); q.connect(addr, now=0.0); return [d for d, _ in q.datagrams_to_send(now=0.0)] * 6
    return []
class P(QuicConnectionProtocol):
    def __init__(s, *a, **k): super().__init__(*a, **k); s.h = H3Connection(s._quic); s.body = b""; s.first = True
    def connect(s, addr, **k):
        for d in fakes(addr): s._transport.sendto(d, addr)
        super().connect(addr, **k)
    def quic_event_received(s, e):
        for x in s.h.handle_event(e):
            if isinstance(x, DataReceived): s.body += x.data
async def main():
    async with connect(ip, 443, configuration=conf(name), create_protocol=P) as p:
        i = p._quic.get_next_available_stream_id(); p.h.send_headers(i, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", name.encode()), (b":path", b"/who")], end_stream=True); p.transmit()
        await asyncio.sleep(.6); print(p.body.decode()[:120] or "пусто")
try: asyncio.run(asyncio.wait_for(main(), 8))
except Exception as e: print("НЕ ОТКРЫЛОСЬ", type(e).__name__)
