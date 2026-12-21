"""ВРЕМЕННЫЙ (этап 3.1, «перед передачей»): разбор `perf script` (стеки) — сколько процессора у netfilter по хукам и кто внутри.
    perf script -i perf.data -F comm,ip,sym | python3 perfagg.py <метка>
Строки RESULT-подобные с префиксом PAGG: доля всех выборок (%) — netfilter всего; по хукам (кто позвал nf_hook_slow:
ip_rcv — prerouting, ip_forward — forward, ip_output — postrouting, __ip_local_out — output, ip_local_deliver — input); внутри хука —
что под nf_hook_slow (nft_do_chain_ipv4 — правила nftables, ipv4_conntrack_* — conntrack, nf_nat_* — NAT); листья nft_* и маршрут."""
import collections
import re
import sys

HOOKS = {"ip_rcv": "prerouting", "ip_forward": "forward", "ip_output": "postrouting", "__ip_local_out": "output",
         "ip_local_deliver": "input", "ip_sublist_rcv": "prerouting", "ip_list_rcv": "prerouting"}


def frames(stream):
    st = []
    for line in stream:
        if not line.strip():
            if st:
                yield st
            st = []
            continue
        if line[0] in " \t":
            p = line.split()
            if len(p) >= 2:
                st.append(re.sub(r"\+0x[0-9a-f]+$", "", p[1]))
        else:
            if st:
                yield st
            st = []
    if st:
        yield st


def main():
    lab = sys.argv[1]
    n = 0
    nf, hook, inner, leaf, nftleaf, route = (collections.Counter() for _ in range(6))
    for st in frames(sys.stdin):
        n += 1
        leaf[st[0]] += 1
        if any(s.startswith(("fib_", "__fib_", "ip_route_input", "ip_route_output")) for s in st[:4]):
            route[st[0]] += 1
        if "nf_hook_slow" not in st:
            continue
        i = st.index("nf_hook_slow")
        nf["all"] += 1
        h = next((HOOKS[s] for s in st[i + 1:i + 6] if s in HOOKS), "other:" + (st[i + 1] if i + 1 < len(st) else "?"))
        hook[h] += 1
        child = st[i - 1] if i > 0 else st[0]
        inner[(h, child)] += 1
        if st[0].startswith(("nft_", "jhash", "__nft", "nf_")):
            nftleaf[st[0]] += 1
    pc = lambda v: f"{100 * v / max(n, 1):.2f}"  # noqa: E731
    print(f"PAGG {lab} samples {n}; netfilter {pc(nf['all'])}%")
    for h, v in hook.most_common():
        print(f"PAGG {lab} hook {h} {pc(v)}%: " + ", ".join(f"{c} {pc(x)}" for (hh, c), x in inner.most_common() if hh == h)[:400])
    print(f"PAGG {lab} nf leaves: " + ", ".join(f"{k} {pc(v)}" for k, v in nftleaf.most_common(18)))
    print(f"PAGG {lab} route leaves: " + ", ".join(f"{k} {pc(v)}" for k, v in route.most_common(10)))
    print(f"PAGG {lab} top leaves: " + ", ".join(f"{k} {pc(v)}" for k, v in leaf.most_common(30)))


if __name__ == "__main__":
    main()
