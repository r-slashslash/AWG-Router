"""one.py <файл с именами тестов> [all] — прогнать их; первый красный — JSON в последней строке. all — не останавливаться."""
import json
import os
import sys
import time

_MONO = time.monotonic
import unittest

names = open(sys.argv[1]).read().split("\n")
names = [n for n in names if n]
allof = len(sys.argv) > 2
bad, n = [], [0]


class R(unittest.TestResult):
    def _bad(self, t, e, k):
        bad.append([unittest.TestCase.id(t) if isinstance(t, unittest.TestCase) else t.id(), k, self._exc_info_to_string(e, t)[-400:]])
        if not allof:
            self.stop()

    def startTest(self, t): n[0] += 1; super().startTest(t)
    def addFailure(self, t, e): self._bad(t, e, "FAIL"); super().addFailure(t, e)
    def addError(self, t, e): self._bad(t, e, "ERROR"); super().addError(t, e)

    def addSubTest(self, t, s, e):
        if e:
            self._bad(t, e, "FAIL")
        super().addSubTest(t, s, e)


t0 = _MONO()
real = os.dup(1)
dn = os.open(os.devnull, os.O_WRONLY)
os.dup2(dn, 1)
os.dup2(dn, 2)
try:
    # по одному классу подряд: setUpClass — один раз
    s = unittest.TestSuite()
    for x in names:
        s.addTests(unittest.defaultTestLoader.loadTestsFromName(x))
    s.run(R())
except BaseException as e:  # noqa: BLE001 — код не загрузился: поломка видна
    bad.append(["<загрузка>", "ERROR", repr(e)[-400:]])
os.write(real, ("\n@@" + json.dumps({"bad": bad, "n": n[0], "s": round(_MONO() - t0, 2)}) + "\n").encode())
os._exit(0)
