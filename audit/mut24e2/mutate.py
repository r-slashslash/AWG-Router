"""Сетевые поломки части 2д2 (временная ветка audit-tmp-24e2-mut): одна поломка в коде ветки перед сетевым тестом.
    mutate.py <имя>"""
import sys

E = "app/engine/__init__.py"
DEL = '                    t.ns(["nft", "delete", "table", "ip", config.NFT_TABLE], check=False)\n'
M = {
    # прежний порядок: таблица панели — отдельной командой раньше таблицы «напрямую»
    "order": [(E, "                if not put:\n" + DEL, ""),
              (E, "                router = t.kind == \"router\" and not config.DRY_RUN\n",
               "                router = t.kind == \"router\" and not config.DRY_RUN\n" + DEL.replace("    ", "", 1))],
}
for path, old, new in M[sys.argv[1]]:
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old))
    open(path, "w").write(s.replace(old, new))
print("mutated:", sys.argv[1])
