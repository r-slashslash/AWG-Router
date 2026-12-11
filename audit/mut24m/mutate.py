"""ВРЕМЕННЫЙ (этап 2.4, часть 5): сетевые поломки защит входа SOCKS5 для стенда audit/p5s — замена строки в коде панели (якорь
ровно один раз). Удалить с веткой audit-tmp-24m-mut.
    mutate.py <имя>   (none — ничего)"""
import sys

M = {
    # первый проход каждого запуска панели «файрвол стоит» без таблицы: порт программе — раньше первого слоя
    "n-fw-first": ("app/engine/server.py",
                   "        from .. import socksbox\n        from . import HOST_NAT_EVERY\n        sc = socksbox.read_conf(hd)\n",
                   "        from .. import socksbox\n        from . import HOST_NAT_EVERY\n"
                   "        if not getattr(self, '_mut_fw', False):\n"
                   "            self._mut_fw = True\n            self._socks_fw_ok = True\n            return\n"
                   "        sc = socksbox.read_conf(hd)\n"),
    # файрвол порта только для IPv4: IPv6 мимо первого слоя
    "n-fw-v4": ("app/socksbox.py", "meta l4proto {{ tcp, udp }} th dport {int(port)} jump sport",
                "meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport {int(port)} jump sport"),
    # таблица не «по факту»: стёртая руками не возвращается до HOST_NAT_EVERY
    "n-fw-fact": ("app/engine/server.py",
                  "now < getattr(self, \"_socks_fw_at\", 0) and \\\n                    socksbox.fw_nft_ok(port, acc):",
                  "now < getattr(self, \"_socks_fw_at\", 0) and \\\n                    True:"),
    # выключатель не останавливает вход
    "n-off-stays": ("app/engine/server.py", "if (self._socks_host_off(t) if host else socksbox.stop()):", "if False:"),
    # снятая галочка не обрывает открытые сессии (новые не пускает файрвол — долгое соединение висит)
    "n-acc-nocut": ("app/socksinput.py", "for s in [s for s in self.sessions if not new.allowed(s.ip)]:", "for s in []:"),
    # сети Docker (172.16/12) — не «локальные»: контейнер сервера проходит при одной «Из интернета»
    "n-local-nets": ("app/socksinput.py", '"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", ', '"127.0.0.0/8", "10.0.0.0/8", '),
}
name = sys.argv[1]
if name == "none":
    print("mutation: none")
    sys.exit(0)
f, old, new = M[name]
s = open(f, encoding="utf-8").read()
n = s.count(old)
if n != 1:
    print(f"mutation {name}: the anchor is there {n} times in {f}")
    sys.exit(1)
open(f, "w", encoding="utf-8").write(s.replace(old, new))
print(f"mutation {name}: {f} changed")
