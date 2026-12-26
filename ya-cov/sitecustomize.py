"""Покрытие строк без сторонних программ (Python 3.12+: sys.monitoring). Включается сам в каждом процессе Python, у которого эта папка
в PYTHONPATH и заданы COV_SRC (папка кода) и COV_OUT (куда писать). Каждая строка пишется в файл в миг первого выполнения — процесс,
убитый SIGKILL, ничего не теряет; потом событие строки выключается, так что тесты идут почти с прежней скоростью."""
import os
import sys

_src, _out = os.environ.get("COV_SRC"), os.environ.get("COV_OUT")
if _src and _out and hasattr(sys, "monitoring"):
    try:
        _src = os.path.realpath(_src).rstrip("/") + "/"
        _m = sys.monitoring
        _state = {"pid": 0, "fd": -1}

        def _fd():
            if _state["pid"] != os.getpid():          # и после fork — свой файл
                _state["pid"] = os.getpid()
                _state["fd"] = os.open(os.path.join(_out, f"{os.getpid()}-{os.urandom(4).hex()}.cov"),
                                       os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC, 0o666)
            return _state["fd"]

        _names = {}

        def _line(code, line):
            f = code.co_filename
            r = _names.get(f)
            if r is None:
                p = os.path.realpath(f)
                r = _names[f] = p[len(_src):] if p.startswith(_src) and not p.startswith(_src + "tests/") else ""
            if r:
                try:
                    os.write(_fd(), f"{r}:{line}\n".encode())
                except OSError:
                    pass
            return _m.DISABLE

        _m.use_tool_id(_m.COVERAGE_ID, "ya-cov")
        _m.register_callback(_m.COVERAGE_ID, _m.events.LINE, _line)
        _m.set_events(_m.COVERAGE_ID, _m.events.LINE)
    except Exception as _e:  # noqa: BLE001
        print("cov:", _e, file=sys.stderr)
