"""Сетевые поломки части 2г этапа 2.4: одна правка кода панели по имени (вне кода выпуска)."""
import sys
M = {"ff-none": ("app/dnsproxy.py", 'if q["name"] == CANARY:', "if False:"),
     "chrome-old": ("app/users.py", "return [addr, addr] if addr else dns",
                    "return [addr] + [d for d in dns if d != addr][:1] if addr else dns")}
f, a, b = M[sys.argv[1]]
s = open(f).read()
assert s.count(a) == 1, (f, a)
open(f, "w").write(s.replace(a, b))
print("mutated", sys.argv[1])
