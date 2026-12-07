"""Сетевые поломки части 2в этапа 2.3 (путь у каждого сервера DNS): python3 audit/mut232c/mutate.py <имя>."""
import sys

D, E = "app/dnsproxy.py", "app/engine/dns.py"
M = {
    # dnsproxy.py не смотрит «each»: все общие серверы путём первого
    "each-ignored": (D, "legs = None if servers else legs_of(route)", "legs = None"),
    # серверы из «each», но все — меткой первого
    "leg-mark": (D, "reply = await self._ask(query, q, m, t, servers, server)",
                 "reply = await self._ask(query, q, mark, tcp, servers, server)"),
    # сервер, трафик к которому правило блокирует, спрашивается напрямую
    "blocked-asked": (E, "                continue                # ни одно правило («По умолчанию» — блок) или правило "
                         "«Блокировать»\n            out, _",
                      "                legs.append((ip, route(self.resolve(\"direct\", st)), \"direct\"))\n"
                      "                continue\n            out, _"),
    # временный блок у сервера пропускается — следующий сервер своим путём
    "temp-skipped": (E, "                return legs or [(ip, None, eff)]", "                continue"),
}
f, old, new = M[sys.argv[1]]
s = open(f).read()
assert s.count(old) == 1, sys.argv[1]
open(f, "w").write(s.replace(old, new))
print("mutated", sys.argv[1])
