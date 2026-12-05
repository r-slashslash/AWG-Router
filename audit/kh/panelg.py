"""Стенд проверки Х (Х-г1): образ панели, у которого первое применение стража в процессе падает один раз — как сбой при
переезде (тогда вход получает закрытый страж, а следующий проход ставит настоящий). Меняет копию кода для сборки образа
audit-kh-panelg, не ветку.
    panelg.py <путь к app/engine/server.py копии>"""
import sys

p = sys.argv[1]
s = open(p, encoding="utf-8").read()
a = "        try:\n            if own:\n                d = os.path.dirname(srv.conf_path)"
b = ("        try:\n            if not getattr(self, '_kh_failed', False):\n                self._kh_failed = True\n"
     "                raise RuntimeError('stand KH: the first guard fails once')\n"
     "            if own:\n                d = os.path.dirname(srv.conf_path)")
assert s.count(a) == 1, s.count(a)
open(p, "w", encoding="utf-8").write(s.replace(a, b))
print("panelg: patched", p)
