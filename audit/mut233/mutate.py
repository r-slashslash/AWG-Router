"""Сетевые поломки этапа 2.3, части 3 (временная ветка): python3 audit/mut233/mutate.py <имя>."""
import sys

MUT = {
    "single-tree": ("app/shaping.py", '        if len(gs) == 1 and not gs[0].get("net"):', "        if True:"),
    "no-subnet-filter": ("app/shaping.py", "        if net:\n            subnets.append", "        if False:\n            subnets.append"),
    "awg-settings-for-all": ("app/engine/speed.py", '"total": protos.get(st, proto, "shaping")',
                             '"total": protos.get(st, "awg", "shaping")'),
    "none-not-kept": ("app/engine/speed.py", "        if p is None:\n            return",
                      "        if p is None:\n            p = {'roots': {}, 'ingress': {}}"),
    "proto-ignored": ("app/engine/speed.py", 'by_proto.setdefault(c.get("proto") or "awg", {})', 'by_proto.setdefault("awg", {})'),
    "iface-is-main": ("app/engine/speed.py", 'dev = val if kind == "iface" else t.iface', "dev = t.iface"),
    "ifb-zero-for-all": ("app/engine/speed.py", '"ifb": shaping.ifb_of(dev, t.iface)', '"ifb": shaping.ifb_for(0)'),
    "ifb-source-no-alpha": ("app/engine/speed.py", "            return shaping.server_of_ifb(ifb)", "            return None"),
}
name = sys.argv[1]
f, a, b = MUT[name]
s = open(f).read()
assert s.count(a) == 1, (name, s.count(a))
open(f, "w").write(s.replace(a, b))
print("breakage", name, "in", f)
