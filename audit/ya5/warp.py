"""Прибор части 5: VPN на самом сервере (WARP, wg-quick со всем трафиком) и настоящие движки: таблица панели, какой она там встаёт, против «таблицы нет».
  python3 warp.py <папка программ> <go|kernel|awgk>        на прежнем стенде audit/s4/net.py"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "..", "s4", "net.py"), encoding="utf-8").read().split("\nonly = sys.argv[3]")[0]
exec(compile(src, os.path.join(HERE, "..", "s4", "net.py"), "exec"), {**globals(), "__file__": os.path.join(HERE, "..", "s4", "net.py")}, globals())
VPN = "172.16.0.2"


def on_server(answers):
    """Туннель на сервере: весь трафик самого сервера — в него; answers — правило «ответы с адреса карты — в карту» (его ставят, чтобы работал SSH)."""
    sh(f"ip link add warp type dummy; ip addr add {VPN}/32 dev warp; ip link set warp up; ip route add default dev warp table 51820; ip rule add not fwmark 51820 lookup 51820 priority 32000; "
       "ip rule add lookup main suppress_prefixlength 0 priority 31999" + (f"; ip rule add from {A1} lookup main priority 31000; ip rule add from {A2} lookup main priority 31001" if answers else ""), "s")


def panel_table(eng, own):
    """Как у панели: главный адрес — `ip route get 1.1.1.1`, интерфейс — маршрут по умолчанию (addrs._wan)."""
    main = re.search(r"src (\S+)", sh("ip route get 1.1.1.1", "s").stdout).group(1)
    es = {inaddr.Entry("awg", a, p, P) for a, p in own}
    if eng == "go":
        es.add(inaddr.Entry("go", "!" + main, P, P))
    return main, inaddr.table(es, "wan1", main, ("srv0",))


for e in ENGINES:
    for answers in (True, False):
        for name, port, own, tab in (("the server's port, no table (1.26.0)", P, (), False), ("the server's port, the panel's table", P, (), True), ("own port 443 at the main address, the panel's table", 443, ((A1, 443),), True)):
            up()
            on_server(answers)
            m, t = panel_table(e, own)
            if tab and ("comment" in t):
                rules(t)
            serve(e)
            dial(e, "c", A1, port)
            got = works("c")
            res(None, f"{e}: a VPN on the server itself, answers of its address {'by the card' if answers else 'as they go'}: {name}", f"connected={'yes' if got else 'no'}; main by the panel {m}; answers {({a: v for a, v in cnt().items() if v})}")
down()
