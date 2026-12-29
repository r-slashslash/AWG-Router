"""opens.py <выход.json> <модуль> — какие файлы репозитория (не app/*.py) открывает каждый тест, его класс и сам модуль при загрузке."""
import json
import os
import sys
import time
import unittest

ROOT = os.path.realpath(os.getcwd()) + "/"
CUR, MAIN = set(), os.getpid()
_MONO = time.monotonic


def hook(ev, a):
    if ev == "open" and a and isinstance(a[0], (str, bytes)) and os.getpid() == MAIN:
        p = os.fsdecode(a[0])
        if not p.startswith("/"):
            p = ROOT + p
        if p.startswith(ROOT) or "/../" in p:
            p = os.path.normpath(p)
            if p.startswith(ROOT):
                r = p[len(ROOT):]
                if not r.endswith((".py", ".pyc")) or r.startswith("tests/") and not r.startswith("tests/test_") and not r.endswith(".pyc"):
                    CUR.add(r)


sys.addaudithook(hook)
RES, CLS = {}, {}


def tid(t):
    return unittest.TestCase.id(t) if isinstance(t, unittest.TestCase) else t.id()


class R(unittest.TestResult):
    def startTest(self, t):
        global CUR
        CLS.setdefault(tid(t).rsplit(".", 1)[0], set()).update(CUR)
        CUR = set()
        self.t0 = _MONO()
        super().startTest(t)

    def stopTest(self, t):
        global CUR
        RES[tid(t)] = [sorted(CUR), round(_MONO() - self.t0, 3)]
        CUR = set()
        super().stopTest(t)


s = unittest.defaultTestLoader.loadTestsFromName(sys.argv[2])
IMP, CUR = CUR, set()
dn = os.open(os.devnull, os.O_WRONLY)
os.dup2(dn, 1)
os.dup2(dn, 2)
r = R()
s.run(r)
with open(sys.argv[1], "w") as f:
    json.dump({"mod": sys.argv[2], "imp": sorted(IMP), "cls": {k: sorted(v) for k, v in CLS.items()}, "t": RES,
               "bad": [tid(x[0]) for x in r.failures + r.errors]}, f)
os._exit(0)
