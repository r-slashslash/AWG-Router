"""Сетевые поломки части 2в этапа 2.4 (временный стенд): одна замена строки по имени — в этом же дереве."""
import sys

M = {
    # программа DNS перечитывает настройки целиком и при смене одних адресов и подсетей (выключатель протокола)
    "light": ("app/dnsproxy.py", "light = old != cfg and listen_only(old, cfg)", "light = False"),
    # ключ программы — цель и адреса: смена набора адресов (режим хоста) перезапускает её
    "restart-addr": ("app/engine/dns.py", "        key = t.key\n        d = self.dns",
                     '        key = (t.key, tuple(cfg["listen"]))\n        d = self.dns'),
    # ключ программы — цель и подсети клиентов: выключатель любого протокола перезапускает её
    "restart-nets": ("app/engine/dns.py", "        key = t.key\n        d = self.dns",
                     '        key = (t.key, tuple(cfg["client_nets"]))\n        d = self.dns'),
    # страж входа не ведёт порт 53 к программе (режим контейнера)
    "guard-nodnat": ("app/engine/routes.py", "return ra if ra and pdns_on(st) else None", "return None"),
    # перехвата 53 в правилах нет (c_dns): режим хоста — единственная линия, маршрутизатор — вторая
    "cdns-none": ("app/nftgen.py", "    if dns_rules:\n        # к адресу DNS на сервере",
                  "    if False:\n        # к адресу DNS на сервере"),
    # SIGHUP закрывает и открывает заново все адреса, а не только ушедшие и новые
    "listeners-reopen": ("app/dnsproxy.py", "for h in [h for h, x in ls.items() if h not in want or x[2] != port]:",
                         "for h in list(ls):"),
}

name = sys.argv[1]
path, old, new = M[name]
with open(path, encoding="utf-8") as f:
    s = f.read()
assert s.count(old) == 1, (name, s.count(old))
with open(path, "w", encoding="utf-8") as f:
    f.write(s.replace(old, new))
print("breakage:", name)
