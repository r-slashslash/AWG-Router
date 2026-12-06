"""Проверка Ц, часть 2: одна поломка из mut_ts2.M — в рабочую копию (для сетевой проверки host_e2e). python3 net_mut.py <номер>"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mut_ts2 import M  # noqa: E402

num = sys.argv[1]
for n, path, old, new, what in M:
    if n == num:
        text = open(path).read()
        assert text.count(old) == 1, f"{num}: строка найдена {text.count(old)} раз"
        open(path, "w").write(text.replace(old, new))
        print(f"поломка {num}: {what}")
        break
else:
    sys.exit(f"нет поломки {num}")
