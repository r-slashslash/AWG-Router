"""Какие строки app выполняет КАЖДЫЙ тест (Python 3.12+). Дочерние процессы пишут в файлы с именем теста (COV_CTX)."""
import os
import sys

_src, _out = os.environ.get("COV_SRC"), os.environ.get("COV_OUT")
if _src and _out and hasattr(sys, "monitoring"):
    try:
        _src = os.path.realpath(_src).rstrip("/") + "/"
        _m = sys.monitoring
        S = {"main": 0, "cur": set(), "pid": 0, "fd": -1, "ctx": os.environ.get("COV_CTX", "")}
        _names = {}

        def _fd():
            if S["pid"] != os.getpid():
                S["pid"] = os.getpid()
                c = S["ctx"].replace("/", "_")[-150:] or "none"
                S["fd"] = os.open(os.path.join(_out, f"{os.getpid()}-{os.urandom(4).hex()}@{c}.cov"),
                                  os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o666)
            return S["fd"]

        def _line(code, line):
            f = code.co_filename
            r = _names.get(f)
            if r is None:
                p = os.path.realpath(f)
                r = p[len(_src):] if p.startswith(_src) else ""
                r = _names[f] = r if r.startswith(("app/", "tools/")) else ""
            if r:
                if S["main"] == os.getpid():
                    S["cur"].add((r, line))
                else:
                    try:
                        os.write(_fd(), f"{r}:{line}\n".encode())
                    except OSError:
                        pass
            return _m.DISABLE

        _m.use_tool_id(_m.COVERAGE_ID, "ya-cov2")
        _m.register_callback(_m.COVERAGE_ID, _m.events.LINE, _line)
        _m.set_events(_m.COVERAGE_ID, _m.events.LINE)
        sys._ya_cov = S
    except Exception as _e:  # noqa: BLE001
        print("cov:", _e, file=sys.stderr)
