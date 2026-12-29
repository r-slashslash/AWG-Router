"""covrun.py <выход.json> <модуль> — файл тестов целиком; у каждого теста — время, итог и строки app, которые он выполнил."""
import json
import os
import sys
import time

_MONO = time.monotonic
import unittest



def tid(t):
    """Имя теста: у некоторых тестов поле id перекрыто строкой."""
    return unittest.TestCase.id(t) if isinstance(t, unittest.TestCase) else t.id()


S = getattr(sys, "_ya_cov", None) or {"cur": set(), "main": 0, "ctx": ""}
S["main"] = os.getpid()
RES, CLS = {}, {}


def restart():
    if hasattr(sys, "monitoring"):
        sys.monitoring.restart_events()


class R(unittest.TextTestResult):
    def startTest(self, t):
        pre, S["cur"] = S["cur"], set()
        CLS.setdefault(type(t).__module__ + "." + type(t).__qualname__, set()).update(pre)
        S["ctx"] = os.environ["COV_CTX"] = tid(t)
        self.t0 = _MONO()
        restart()
        super().startTest(t)

    def note(self, t, what, msg=""):
        RES.setdefault(tid(t), {})["r"] = what
        if msg:
            RES[tid(t)]["msg"] = msg[-600:]

    def addSuccess(self, t): self.note(t, "ok"); super().addSuccess(t)
    def addSkip(self, t, why): self.note(t, "skip", why); super().addSkip(t, why)
    def addFailure(self, t, e): self.note(t, "FAIL", self._exc_info_to_string(e, t)); super().addFailure(t, e)
    def addError(self, t, e): self.note(t, "ERROR", self._exc_info_to_string(e, t)); super().addError(t, e)

    def addSubTest(self, t, s, e):
        if e:
            self.note(t, "FAIL", self._exc_info_to_string(e, t))
        super().addSubTest(t, s, e)

    def stopTest(self, t):
        cur, S["cur"] = S["cur"], set()
        d = RES.setdefault(tid(t), {})
        d.setdefault("r", "ok")
        d["s"] = round(_MONO() - self.t0, 3)
        by = {}
        for f, l in cur:
            by.setdefault(f, []).append(l)
        d["c"] = {f: sorted(v) for f, v in by.items()}
        super().stopTest(t)
        restart()


S["cur"] = set()
suite = unittest.defaultTestLoader.loadTestsFromName(sys.argv[2])
imp, S["cur"] = S["cur"], set()
r = unittest.TextTestRunner(resultclass=R, verbosity=0, stream=open(os.devnull, "w")).run(suite)


def pack(s):
    by = {}
    for f, l in s:
        by.setdefault(f, []).append(l)
    return {f: sorted(v) for f, v in by.items()}


with open(sys.argv[1], "w") as f:
    json.dump({"mod": sys.argv[2], "tests": RES, "cls": {k: pack(v) for k, v in CLS.items()}, "imp": pack(imp)}, f)
os._exit(0)
