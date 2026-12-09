"""Сетевые поломки части 5б (DNS приложения перенесённому своему входу): заменить строку кода, container_e2e.py router должен
покраснеть.  python3 audit/mut235b/mutate.py <имя>"""
import sys

M = {
    # подмены адреса к AmneziaDNS нет: ответ шёл бы на адрес клиента
    "nat_direct": ("app/routernet.py", "        if nat_direct:\n", "        if False:\n"),
    # правило ip rule к её адресу (панель) — без него запрос уходит в связь, к маршрутизатору
    "iprule-panel": ("app/routernet.py", "    for i, d in enumerate(sorted(set(direct_dns))[:7], start=1):\n",
                     "    for i, d in enumerate([], start=1):\n"),
    # то же правило в start.sh (до первого прохода панели)
    "iprule-start": ("awg-server/start.sh", '      ip rule add pref "$((RT - i))" to "$d/32" iif "$IFC" lookup main\n',
                     "      true\n"),
    # адрес AmneziaDNS за awg0 (подсеть клиентов) — тоже «достаём»
    "noskip": ("app/engine/server.py", "                                             skip=(srv.iface,))\n",
               "                                             skip=())\n"),
    # исключение — к любому порту адреса AmneziaDNS
    "dport-any": ("app/routernet.py",
                  "        fwd.append(f'\\t\\tiifname \"{w}\" ip daddr {{ {ds} }} meta l4proto {{ tcp, udp }} th dport 53 accept')\n",
                  "        fwd.append(f'\\t\\tiifname \"{w}\" ip daddr {{ {ds} }} accept')\n"),
}
name = sys.argv[1]
if name == "none":
    sys.exit(0)
path, old, new = M[name]
t = open(path).read()
assert t.count(old) == 1, f"{name}: the line is not there once in {path}"
open(path, "w").write(t.replace(old, new))
print("mutated", name, path)
