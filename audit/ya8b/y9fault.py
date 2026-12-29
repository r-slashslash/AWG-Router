"""ВРЕМЕННО, проверка Я, часть 8б: сбой на N-м вызове (только в образе стенда; app/system.py в нём кончается вызовом arm(globals())).
/data/y9fault — {"id": …, "mod": "app/leave.py", "fn": "recreate_with_port", "n": 7, "how": "refuse|late|kill", "mut": true}; n = 0 — только записать
вызовы в /data/y9calls. Сработал — файл убран (один раз). Считаются Docker (кроме GET), команды хоста и сети (кроме чтения), запись файлов."""
import builtins
import errno
import json
import os
import subprocess
import sys

SPEC, LOG = "/data/y9fault", "/data/y9calls"
ST = {"id": None, "n": 0}
G = {}
_open, _os_open, _replace, _unlink = builtins.open, os.open, os.replace, os.unlink
READ = {"show", "list", "is-active", "is-enabled", "status", "cat", "-C", "-j", "genkey", "pubkey", "genpsk", "daemon-reload", "strip", "-S"}


def spec():
    try:
        with _open(SPEC) as f:
            s = json.load(f)
    except (OSError, ValueError):
        return None
    if s.get("mod") and not (sys.argv and sys.argv[0].endswith(s["mod"])):
        return None
    if s.get("fn"):
        f, names = sys._getframe(2), set()
        while f:
            names.add(f.f_code.co_name)
            f = f.f_back
        if s["fn"] not in names:
            return None
    return s


def hit(kind, what):
    s = spec()
    if not s:
        return None
    if ST["id"] != s["id"]:
        ST.update(id=s["id"], n=0)
    ST["n"] += 1
    fired = ST["n"] == s["n"]
    with _open(LOG, "a") as f:
        f.write(f"{ST['n']}\t{kind}\t{what[:150]}\t{'<<< ' + s['how'] if fired else ''}\n")
    if not fired:
        return None
    try:
        _unlink(SPEC)
    except OSError:
        pass
    if s["how"] == "kill":
        os._exit(137)
    return s["how"]


def arm(g):
    G.update(g)
    api, run = g["docker_api"], g["run"]

    def docker_api(method, path, *a, **k):
        how = hit("docker", f"{method} {path}") if method != "GET" else None
        if how == "refuse":
            raise G["SysError"](f"Docker API {method} {path}: HTTP 500 refused by the stand")
        if how == "late":
            raise TimeoutError("timed out")
        return api(method, path, *a, **k)

    def run_(cmd, **k):
        own = cmd[cmd.index("--") + 1:] if cmd and cmd[0] == "nsenter" and "--" in cmd else cmd
        how = None if READ & set(own) else hit("run", " ".join(own).replace("\n", " "))
        if how == "late":
            raise subprocess.TimeoutExpired(cmd, k.get("timeout", 30))
        if how == "refuse":
            if k.get("check", True):
                raise G["SysError"](f"{' '.join(own[:4])}: refused by the stand")
            return subprocess.CompletedProcess(cmd, 1, "", "refused by the stand")
        return run(cmd, **k)

    def bad(how, p):
        if how:
            raise OSError(errno.ENOSPC if how == "refuse" else errno.EIO, "No space left on device" if how == "refuse" else "Input/output error", p)

    def mine(p):
        return isinstance(p, str) and p not in (SPEC, LOG) and not p.startswith(("/dev/", "/proc/self", "/sys/")) and not p.endswith((".pyc", "y9calls"))

    def replace(a, b, **k):
        if mine(a):
            bad(hit("file", f"replace {b}"), b)
        return _replace(a, b, **k)

    def unlink(p, **k):
        if mine(p):
            bad(hit("file", f"unlink {p}"), p)
        return _unlink(p, **k)

    def open_(p, mode="r", *a, **k):
        if mine(p) and any(c in mode for c in "wax+"):
            bad(hit("file", f"open {p}"), p)
        return _open(p, mode, *a, **k)

    def os_open(p, flags, *a, **k):
        if mine(p) and flags & (os.O_WRONLY | os.O_RDWR) and flags & os.O_CREAT:
            bad(hit("file", f"os.open {p}"), p)
        return _os_open(p, flags, *a, **k)
    g["docker_api"], g["run"] = docker_api, run_
    builtins.open, os.open, os.replace, os.unlink = open_, os_open, replace, unlink
