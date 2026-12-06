"""Проверка Ц, часть 1б: поломка защиты по имени — замена куска кода (стенд, не код выпуска). Тест после неё должен упасть."""
import sys

M = {
    # c_link маршрутизатора пропускает только клиентов AmneziaWG (подсеть WireGuard выпала из списка)
    "n-clink": ("app/engine/routes.py",
                'return {"subnets": [n for n, _ in system.input_nets(t)], "net": t.link["subnet"]}',
                'return {"subnets": [n for n, _ in system.input_nets(t)][:1], "net": t.link["subnet"]}'),
    # защита хоста awgr_out: ключ без подсетей входов — включённый позже WireGuard в таблицу не попадает
    "n-outkey": ("app/engine/server.py", "        key = (nets, tuple(bridges))", "        key = ((net,), tuple(bridges))"),
    # новый маршрутизатор: записи без подмены — только у клиентов AmneziaWG
    "n-flush": ("app/engine/server.py",
                "        for n, _ in system.input_nets(t):\n            routernet.flush_unnatted(t, n)",
                "        for n in (net,):\n            routernet.flush_unnatted(t, n)"),
    # start.sh: файл стража есть, а связи нет (мост до панели) — не закрыт
    "n-nolink-open": ("awg-server/start.sh",
                      '    echo "AWG Router guard: no link to the router — clients wait for it"\n'
                      '    closed "$IFC" || CLOSED_FAILED=1\n',
                      '    echo "AWG Router guard: no link to the router — clients wait for it"\n'),
    # страж: в связь — куда угодно, а не только на адрес готовности (текст «rt ip nexthop» остаётся)
    "n-guard-any": ("app/routernet.py",
                    """           f'\\t\\tiifname "{w}" oifname "{link}" rt ip nexthop {ready} accept']""",
                    """           f'\\t\\tiifname "{w}" oifname "{link}" accept',
           f'\\t\\tiifname "{w}" oifname "{link}" rt ip nexthop {ready} accept']"""),
}


def main():
    root = sys.argv[2] if len(sys.argv) > 2 else "."
    name = sys.argv[1]
    f, a, b = M[name]
    p = f"{root}/{f}"
    s = open(p).read()
    if s.count(a) != 1:
        print(f"mutation {name}: {s.count(a)} matches")
        return 2
    open(p, "w").write(s.replace(a, b))
    print(f"mutation {name} applied to {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
