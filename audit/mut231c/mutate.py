"""Сетевые поломки части 1в этапа 2.3 (временный стенд): host_e2e.py должен покраснеть на каждой."""
import sys

M = {
    "one-dns": ("app/engine/dns.py", '        if getattr(t, "kind", None) != "host":\n            _, listen, net = las[0]',
                '        if True:\n            _, listen, net = las[0]'),
    "one-target": ("app/engine/routes.py",
                   '        if config.DRY_RUN or getattr(t, "kind", None) != "host":\n            return self.dns_redirect(t, st)',
                   '        if True:\n            return self.dns_redirect(t, st)'),
    "sni-restart": ("app/engine/sni.py", '        key = f"{t.key}|{config.SNI_PROXY_PORT}"',
                    '        key = f"{t.key}|{listens}|{config.SNI_PROXY_PORT}"'),
    "dns-restart-all": ("app/engine/dns.py", "        self._stop_dns(gone)", "        self._stop_dns(None if gone else [])"),
    "hold-ignored": ("app/engine/__init__.py",
                     'present = cur.returncode == 0 and nftgen.HOLD_MARK not in (getattr(cur, "stdout", "") or "")',
                     'present = cur.returncode == 0'),
}
f, old, new = M[sys.argv[1]]
s = open(f).read()
assert s.count(old) == 1, sys.argv[1]
open(f, "w").write(s.replace(old, new))
print("broken:", sys.argv[1])
