"""Сетевые поломки части 2д этапа 2.4 (DNS клиентов без панели): одна правка кода панели по имени (вне кода выпуска)."""
import sys
M = {
    "router-no-chain": ("app/routernet.py", "+ dnsaway.chain(link, router_ip, dns) +", "+ '' +"),
    "stop-drops-router-hold": ("app/engine/__init__.py", "                            self._save_router_hold(t, away, True)\n",
                               "                            pass\n"),
    "startsh-none": ("awg-server/start.sh", 'nft -f "$AWAY" 2>/dev/null || echo', 'true || echo'),
    "stop-host-no-table": ("app/engine/__init__.py", "                    self._away_host_on(t, away)\n", "                    pass\n"),
    "awg-unit-none": ("app/system.py", "ExecStartPre=-/bin/sh -c 'f={config.HOST_AWG_DIR}/{AWAY_NAME.format(iface=\"%i\")};",
                      "ExecStartPre=-/bin/sh -c 'exit 0; f={config.HOST_AWG_DIR}/{AWAY_NAME.format(iface=\"%i\")};"),
    "wg-unit-none": ("app/wginput.py", "! nft list table ip {T} >/dev/null 2>&1 && nft -f \"$$0\"; exit 0' {_unit_arg(away)}",
                     "false; exit 0' {_unit_arg(away)}"),
    "no-drop-on-apply": ("app/engine/__init__.py", "                self._drop_away(t)\n", "                pass\n"),
    "uninstall-host-not-now": ("app/uninstall.py", '            t.ns(["nft", "-f", "-"], input=text, timeout=30)\n', ""),
}
f, a, b = M[sys.argv[1]]
s = open(f).read()
assert s.count(a) == 1, (f, a)
open(f, "w").write(s.replace(a, b))
print("mutated", sys.argv[1])
