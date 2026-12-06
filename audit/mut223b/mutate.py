"""Ломка сетевых защит режима хоста (этап 2.2, часть 3б): поломка по имени → tests/host_e2e.py должен покраснеть.
Запуск: python3 audit/mut223b/mutate.py <имя> (из корня репозитория, до теста)."""
import sys

M = {
    "wg-not-in-rules": ("app/system.py",
                        "        names.append(config.WG_IFACE)\n    return names",
                        "        pass\n    return names"),
    "closed-open": ("app/system.py",
                    '    if getattr(t, "kind", None) == "host" and config.WG_IFACE not in client_ifaces(t):\n        return [config.WG_IFACE]',
                    '    if False:\n        return [config.WG_IFACE]'),
    "sni-redirect": ("app/nftgen.py",
                     '(f"dnat to {sniff_addr}:{int(sniff_port)}" if sniff_addr else f"redirect to :{int(sniff_port)}")',
                     'f"redirect to :{int(sniff_port)}"'),
    "v6-awg-only": ("app/engine/server.py",
                    "        names = system.client_ifaces(t) + system.closed_ifaces(t)   # режим хоста: и awgw0, включён он или нет\n        key = (t.key, tuple(names))",
                    "        names = [t.iface]\n        key = (t.key, tuple(names))"),
    "c2c-cross": ("app/nftgen.py",
                  "            see = (c2c.get(a, True) if isinstance(c2c, dict) else bool(c2c)) if a == b else False",
                  "            see = (c2c.get(a, True) if isinstance(c2c, dict) else bool(c2c)) if a == b else True"),
    "postup-no-forward": ("app/awgserver.py",
                          '          "iptables -I FORWARD -i %i -j ACCEPT; "\n',
                          '          ""\n'),
    "no-nat-back-wg": ("app/engine/__init__.py",
                       "                if t.kind == \"host\" and w is not None and (flushed or fresh) and not w.starting():\n                    self._host_nat_back(w)",
                       "                if False:\n                    self._host_nat_back(w)"),
    "no-nat-watch": ("app/engine/__init__.py",
                     "                self._host_nat_watch(t)         # пересылка и NAT PostUp — и после сброса одних правил iptables",
                     "                pass"),
    "unit-starts-without-rules": ("app/wginput.py",
                                  'echo "AWG Router: no rules of the panel - the WireGuard server waits for the panel" >&2; exit 1',
                                  'exit 0'),
    "unit-no-hold": ("app/wginput.py",
                     '[ -f "$$0" ] && nft -f "$$0" && exit 0; echo "AWG Router: no rules of the panel',
                     '[ -f "$$0" ] && exit 0; echo "AWG Router: no rules of the panel'),
    "no-hold-restore": ("app/engine/server.py",
                        "                        t.write_file(wgp[0], wginput.HOLD_RESTORE, 0o600)",
                        "                        pass"),
    "no-ufw-start": ("app/wginput.py",
                     "        system.open_firewall_udp(srv, awgserver.parse(srv.read_file(srv.conf_path) or \"\").port)",
                     "        pass"),
    "no-awg-quick": ("app/wginput.py",
                     'exec {HOST_BIN}/awg-quick up "$$0"\'',
                     'exit 1\''),
    "switch-no-stop": ("app/wginput.py",
                       '    _host(["systemctl", "disable", "--now", system.WG_UNIT], timeout=60)\n    return True',
                       '    return False'),
}

if __name__ == "__main__":
    name = sys.argv[1]
    path, old, new = M[name]
    with open(path) as f:
        s = f.read()
    if s.count(old) != 1:
        print(f"MUTATION {name}: the text is not in {path} exactly once ({s.count(old)})")
        sys.exit(2)
    with open(path, "w") as f:
        f.write(s.replace(old, new))
    print(f"MUTATION {name}: {path}")
