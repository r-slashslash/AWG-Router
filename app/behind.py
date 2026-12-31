"""Сети за клиентами: чей это адрес (проверка Я: Я6б.13, Я14.10).

У клиента в файле сервера бывает не один адрес: роутер офиса со своей сетью (`AllowedIPs = 10.8.1.6/32, 192.168.77.0/24`), второй адрес. Сервер
пускает их все, и идти они должны туда же, куда сам клиент. Раньше правила знали только его адрес: целая сеть шла «По умолчанию» — мимо
«Блокировать» и своего выхода, а с правилами по сайтам не открывалась вовсе. Таблица — одна на всех, кто решает по адресу отправителя: правила
ядра (nftgen), посредник правил по сайтам, DNS на сервере, обрыв соединений (ctflush.py), учёт трафика и пределы скорости. Таких клиентов
нет — она пуста, и всё байт в байт прежнее.

Только стандартная библиотека и ничего из пакета: файл берут и программы панели (sniproxy.py, dnsproxy.py, ctflush.py)."""
from __future__ import annotations

import ipaddress


def plan(clients) -> list[tuple[str, str, str]]:
    """Строки списка клиентов ("ip", "nets", "enabled", "proto") → [(сеть, адрес клиента, протокол)], узкие первыми: первая подошедшая и есть
    ответ, как у самого сервера. Клиент, чей адрес попал в чужую сеть (роутеру записана вся подсеть VPN), — тоже строкой: он сам себе хозяин.
    Одна сеть у двоих: включённый, а из включённых — последний в файле (так её отдаёт awg); сеть отключённого внутри сети включённого — не его."""
    rows = [(ipaddress.ip_network(n), c["ip"], c.get("proto") or "awg", bool(c.get("enabled", True)))
            for c in clients for n in c.get("nets") or ()]
    if not rows:
        return []
    live = [r for r in rows if r[3]]
    best = {}
    for net, ip, proto, on in sorted(rows, key=lambda r: r[3]):         # включённые — последними, порядок файла остаётся
        if on or not any(net.subnet_of(n) for n, who, p, _ in live if p == proto and who != ip):
            best[net, proto] = ip
    spans = [(int(n.network_address), int(n.broadcast_address), ip) for n, ip, _, _ in rows]
    for c in clients:
        if c.get("ip"):
            a = int(ipaddress.IPv4Address(c["ip"]))
            if any(lo <= a <= hi and who != c["ip"] for lo, hi, who in spans):
                best[ipaddress.ip_network(c["ip"]), c.get("proto") or "awg"] = c["ip"]
    return [(str(n), ip, p) for (n, p), ip in sorted(best.items(), key=lambda x: (-x[0][0].prefixlen, int(x[0][0].network_address), x[0][1]))]


class Behind:
    """Готовая таблица у того, кто спрашивает: rows — [[сеть, адрес клиента, …], …] в порядке plan."""

    def __init__(self, rows=()):
        nets = [(ipaddress.ip_network(r[0]), str(r[1])) for r in rows or ()]
        self.spans = [(int(n.network_address), int(n.broadcast_address), ip) for n, ip in nets]

    def owner(self, ip: str) -> str | None:
        """Адрес клиента, чей это адрес; None — в таблице его нет: сам по себе."""
        if not self.spans:
            return None
        try:
            a = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        return next((who for lo, hi, who in self.spans if lo <= a <= hi), None)

    def client(self, ip: str) -> str:
        return self.owner(ip) or ip


class Keys(dict):
    """{адрес клиента: ключ}: на адрес из сети за клиентом отвечает его ключом."""

    def __init__(self, keys: dict, rows=()):
        super().__init__(keys)
        self.behind = Behind(rows)

    def get(self, ip, default=None):
        return super().get(self.behind.client(ip), default)
