"""Временный стенд части 1б: поломка одной защиты нового устройства — router_e2e.py должен покраснеть."""
import sys

M = {
    "nexthop": ("app/routernet.py", 'oifname "{link}" rt ip nexthop {ready} accept', 'oifname "{link}" accept'),
    "nullsnat": ("app/routernet.py", "snat to ip saddr", "counter"),
    "ready-early": ("awg-server/router.sh", 'if [ "$ok" = 1 ]; then', "if true; then"),
    "clink-drop": ("app/nftgen.py", '\\t\\tiifname "{w}" drop\n\\t}}""", f"""\\tchain c_link_nat',
                   '\\t\\tiifname "{w}" accept\n\\t}}""", f"""\\tchain c_link_nat'),
    "clink-nat": ("app/nftgen.py", 'oifname != "{config.IFACE_PREFIX}*" masquerade', 'oifname != "{config.IFACE_PREFIX}*" counter'),
    "guard6": ("app/routernet.py", "reject with icmpv6 type admin-prohibited", "counter"),
    "dns-dnat": ("app/routernet.py", "th dport 53 dnat to {dns_to}:53", "th dport 53 counter"),
    "app-dns": ("app/routernet.py", "meta l4proto {{ tcp, udp }} th dport 53 accept'", "accept'"),
    "closed": ("awg-server/start.sh", 'iifname "$IFC" reject with icmp type admin-prohibited', 'iifname "$IFC" counter'),
    "rpfilter": ("app/engine/server.py", '"net.ipv4.conf.all.rp_filter=2", ', ""),
    "guard-reject": ("app/routernet.py", "fwd += [f'\\t\\tiifname \"{w}\" reject with icmp type admin-prohibited',",
                     "fwd += [f'\\t\\tiifname \"{w}\" counter',"),
    "target-refresh": ("app/engine/__init__.py", '            elif t.kind == "router":\n', '            elif t.kind == "router-":\n'),
    "guard-file": ("app/engine/server.py", " or (isinstance(srv, system.ContainerTarget) and srv.guard_capable())", ""),
}
f, old, new = M[sys.argv[1]]
s = open(f).read()
assert s.count(old) == 1, (sys.argv[1], s.count(old))
open(f, "w").write(s.replace(old, new))
print("mutated", sys.argv[1], f)
