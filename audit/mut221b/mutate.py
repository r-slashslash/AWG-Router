"""Стенд ломки части 1б этапа 2.2: поломка по номеру — замена строки в коде; сетевой тест после неё должен упасть."""
import sys

M = {
    "wg-nofile-open": ("awg-server/start.sh", '  closed "$IFACE" || CLOSED_FAILED=1\n  GUARDED=1\nelse',
                       '  GUARDED=1\nelse'),
    "guard-link-new": ("app/routernet.py", r"""f'\t\tiifname "{link}" drop']""", "]"),
    "bridge-no-master": ("app/routernet.py",
                         '        system.run([*rns, "ip", "link", "set", port, "master", VETH_NAME], timeout=10)\n', ""),
    "bridge-no-ip": ("app/routernet.py",
                     "        system.run([*ns, \"ip\", \"addr\", \"add\", f\"{lay['router']}/{lay['prefix']}\", \"dev\", VETH_NAME], "
                     "timeout=10)\n", ""),
    "no-wg-net": ("app/system.py", '    if wn:\n        out.append((wn, t.link["wg"]))\n', ""),
    "guard6-open": ("app/routernet.py", "reject with icmpv6 type admin-prohibited", "accept"),
    "wg-no-pair": ("app/wginput.py", '    if lay.get("driver") == "veth" and router_pid:', "    if False:"),
}


def main():
    name = sys.argv[1]
    f, a, b = M[name]
    s = open(f).read()
    if s.count(a) != 1:
        print(f"mutation {name}: {s.count(a)} matches")
        return 2
    open(f, "w").write(s.replace(a, b))
    print(f"mutation {name} applied to {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
