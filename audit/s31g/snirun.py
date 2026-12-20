"""Посредник для стенда: имя сайта — сразу (клиент стенда молчит или шлёт нули), KIND=name — сайт из правила, иначе — не из списка.
Прокси стенда имён не знает: по имени просится тот же адрес — дорога и ожидания те же."""
import os, sys
sys.path.insert(0, os.environ["CODE"])
from app import sniproxy
name = "video.example" if os.environ["KIND"] == "name" else None
async def peek(sock, dport):
    return b"", name
sniproxy.peek_name = peek
if hasattr(sniproxy, "socks_connect"):
    real = sniproxy.socks_connect
    async def conn(s, host, ip, port, mark=0):
        return await real(s, None, ip, port, mark)
    sniproxy.socks_connect = conn
real_open = sniproxy.Sniffer.open_listener
def open_listener(self, host, port):           # у людей по умолчанию — cubic, а в песочнице — bbr: посреднику — как у людей
    r = real_open(self, host, port)
    r[0].setsockopt(6, 13, b"cubic")
    return r
sniproxy.Sniffer.open_listener = open_listener
sys.argv = ["sniproxy.py", os.environ["SNICONF"]]
sniproxy.main()
