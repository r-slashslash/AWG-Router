"""Ломка исправления #70 для стенда (задание mut в audit-70.yml): python3 audit/d70/mutate.py <имя>.
none — без ломки; no-direct — exit_direct всегда «нет»; mark-only — метка туннеля снова с адреса (bind_ok исправлен);
bind-only — выход к частному адресу снова зависит от исходящего адреса (метка исправлена)."""
import sys

ROUTES = "app/engine/routes.py"
MUTS = {
    "no-direct": (ROUTES, "        return srcaddr.private(ip)", "        return False"),
    "mark-only": (ROUTES, "        if b == srcaddr.SYSTEM or self.exit_direct(u):\n            return 0",
                  "        if b == srcaddr.SYSTEM:\n            return 0"),
    "bind-only": (ROUTES, "        if b == srcaddr.SYSTEM or self.exit_direct(u):\n            return True",
                  "        if b == srcaddr.SYSTEM:\n            return True"),
}

name = sys.argv[1]
if name != "none":
    path, old, new = MUTS[name]
    s = open(path).read()
    assert s.count(old) == 1, (name, s.count(old))
    open(path, "w").write(s.replace(old, new))
print("mutation:", name)
