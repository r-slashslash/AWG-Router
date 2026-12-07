"""Сетевые поломки части 2б этапа 2.3 (временный стенд): одна замена строки по имени — в этом же дереве."""
import sys

M = {
    # страж входа WireGuard ведёт 53 к программе AmneziaWG (порт 53), а не к своей
    "guard-port": ("app/engine/routes.py", "return ra, dns_port(proto, True)", "return ra, 53"),
    # правила маршрутизатора: перехват по подсети не ставится (вторая линия)
    "router-nets": ("app/nftgen.py", 'if "/" in str(k) or k in names:', "if k in names:"),
    # перехват — у всех клиентов, а не только у протоколов с «DNS на сервере» (режим хоста)
    "host-all": ("app/engine/routes.py", 'if how == "iface" and pdns_on(st, p)}', 'if how == "iface"}'),
    # программа протокола — с настройками AmneziaWG (серверы, шифрование)
    "awg-settings": ("app/engine/dns.py", "            sec = protos.section(st, name)\n            if shared:",
                     '            sec = protos.section(st, "awg")\n            if shared:'),
    # 853 закрыт всем клиентам
    "dot-all": ("app/nftgen.py", "f'\\t\\tiifname {ifm(dns_ifs)} tcp dport 853 reject with tcp reset',",
                "f'\\t\\tiifname {ifm(names)} tcp dport 853 reject with tcp reset',"),
}

name = sys.argv[1]
path, old, new = M[name]
with open(path, encoding="utf-8") as f:
    s = f.read()
assert s.count(old) == 1, (name, s.count(old))
with open(path, "w", encoding="utf-8") as f:
    f.write(s.replace(old, new))
print("breakage:", name)
