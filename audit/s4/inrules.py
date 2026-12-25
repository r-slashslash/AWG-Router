"""ВРЕМЕННЫЙ прототип этапа 4 (часть 1): таблица «адрес и порт, куда звонят → сервер». Один текст — и стенду сетей, и стенду настоящей
панели; часть 2 берёт его в app/. Правила:
  * свой порт: (адрес, порт) → порт сервера; «*» — любой адрес этого сервера (домен, внешний адрес облака 1:1);
  * режим хоста, движок ядра: меняется только порт — адрес остаётся тем, куда позвонили (ядро с него и ответит, и дорога ответа — его);
  * режим хоста, amneziawg-go: на главный адрес — но только тем, кому ядро ответило бы через интерфейс интернета (fib saddr oif): соседу
    во внутренней сети ядро само отвечает с нужного адреса;
  * amneziawg-go, адрес без своего порта: то же правило «на главный»;
  * режим контейнера: прямо во вход (адрес контейнера), раньше правил Docker."""
PRIO = -105         # dstnat - 5: раньше Docker и всего, что стоит на dstnat
TABLE = "awgr_in"


def table(own, servers, wan=None, main=None, exits=(), skip=()):
    """own: [(адрес | "*", порт, протокол)]; servers: {протокол: {"port", "go", "ip"}} (ip — адрес входа в режиме контейнера);
    exits: порты обратных выходов на amneziawg-go; skip — интерфейсы клиентов."""
    out = []
    if skip:
        out.append("iifname { %s } return" % ", ".join(f'"{x}"' for x in skip))
    for addr, port, p in sorted(own, key=lambda x: x[0] == "*"):        # «любой адрес» — после названных
        s = servers[p]
        at = "fib daddr type local" if addr == "*" else f"ip daddr {addr}"
        m = f"meta nfproto ipv4 {at} udp dport {port}"
        if s.get("ip"):
            out.append(f"{m} counter dnat ip to {s['ip']}:{s['port']}")
            continue
        if s.get("go"):
            out.append(f"{m} fib saddr oifname \"{wan}\" counter dnat ip to {main}:{s['port']}")
        # «dnat to :порт» в таблице inet старый nft (0.9.3, 0.9.8) не ставит («Protocol error»): названному адресу — он же, любому — redirect
        # (главный адрес интерфейса, на который пришло: ответ по записи соединения уходит с того, куда позвонили)
        out.append(f"{m} counter " + (f"redirect to :{s['port']}" if addr == "*" else f"dnat ip to {addr}:{s['port']}"))
    go = sorted({s["port"] for s in servers.values() if s.get("go") and not s.get("ip")} | set(exits))
    if go:
        out.append(f"meta nfproto ipv4 fib daddr type local ip daddr != {main} udp dport {{ {', '.join(map(str, go))} }} "
                   f"fib saddr oifname \"{wan}\" counter dnat ip to {main}")
    body = "\n".join("\t\t" + x for x in out)
    return (f"table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n\tchain pre {{\n"
            f"\t\ttype nat hook prerouting priority {PRIO}; policy accept;\n{body}\n\t}}\n}}\n")


def gate(ports=(), pairs=(), anywhere=()):
    """Ворота: ports — порты серверов (как сейчас), pairs — (адрес, порт) своих портов, anywhere — свои порты «на любом адресе»."""
    r = []
    p = sorted(set(ports) | set(anywhere))
    if p:
        r.append(f"udp dport {{ {', '.join(map(str, p))} }} fib daddr type local counter drop")
    for a, d in pairs:
        r.append(f"ip daddr {a} udp dport {d} counter drop")
    body = "\n".join("\t\t" + x for x in r)
    return (f"table inet t_gate\ndelete table inet t_gate\ntable inet t_gate {{\n\tchain pre {{\n\t\ttype filter hook prerouting priority raw; "
            f"policy accept;\n{body}\n\t}}\n}}\n")


if __name__ == "__main__":
    print(table([("198.51.100.20", 443, "awg"), ("*", 8443, "wg")],
                {"awg": {"port": 47823, "go": True}, "wg": {"port": 6184, "go": False}}, "eth0", "198.51.100.10", (51999,), ("awg0", "awgw0")))
    print(table([("198.51.100.20", 443, "awg")], {"awg": {"port": 47823, "ip": "172.17.0.2"}}))
    print(gate([47823], [("198.51.100.20", 443)], [8443]))
