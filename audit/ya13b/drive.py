"""drive.py cov <N> <из> | plan <папка с покрытием> | mut <N> <из> | solo <N> <из> | flake <N> <из> <раз>  — всё на машине GitHub, от root.
Папки: /w/src — код проверки, /w/prev — 1.26.0, /w/i/* — копии для работников, /w/out — итоги."""
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

W = Path(os.environ.get("YAW", "/w"))
HERE = Path(__file__).resolve().parent
PY = os.environ.get("YAPY", sys.executable)
OUT = W / "out"
OUT.mkdir(parents=True, exist_ok=True)
JOBS = int(os.environ.get("YAJ", "6"))


def box(root, cmd, limit, env=None):
    e = {"PATH": os.environ["PATH"], "HOME": "/root", "LANG": "C.UTF-8", "AWGR_PREV_SRC": str(W / "prev"), "PYTHONDONTWRITEBYTECODE": "1",
         "BOX_RW": str(W), **(env or {})}
    lim = ["systemd-run", "--scope", "-q", "-p", "MemoryMax=2G", "-p", "MemorySwapMax=0", "-p", "TasksMax=700"] if os.environ.get("YALIMIT") else []
    p = subprocess.Popen([*lim, "unshare", "-nmp", "--fork", "--kill-child", PY, "-I", str(HERE / "box.py"), str(root), *cmd], env=e,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=limit)
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.kill()
        try:
            p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        return 124, ""


def pool(items, fn, n=JOBS):
    it, lock = iter(items), threading.Lock()

    def w(i):
        while True:
            with lock:
                x = next(it, None)
            if x is None:
                return
            try:
                fn(i, x)
            except Exception as e:  # noqa: BLE001
                print("!!", x if isinstance(x, str) else str(x)[:200], repr(e), flush=True)
    ts = [threading.Thread(target=w, args=(i,)) for i in range(n)]
    [t.start() for t in ts]
    [t.join() for t in ts]


def copy(i):
    d = W / "i" / str(i)
    if not d.exists():
        shutil.copytree(W / "src", d, symlinks=True)
    return d


def runtests(root, names, limit, allof=False, env=None, pre=(), tag=""):
    f = W / "i" / (root.name + tag + ".names")
    f.write_text("\n".join(names))
    rc, out = box(root, [*pre, PY, str(HERE / "one.py"), str(f), *(["all"] if allof else [])], limit,
                  {"PYTHONPATH": str(root), "BOX_RW": str(root), "FAKETIME_DONT_FAKE_MONOTONIC": "1", "FAKETIME_NO_CACHE": "1", **(env or {})})
    k = out.rfind("\n@@")
    if k < 0:
        return {"bad": [["<срок>" if rc == 124 else "<конец без ответа>", "HANG", f"rc={rc} " + out[-300:]]], "n": 0, "s": limit, "hang": 1}
    return json.loads(out[k + 3:].splitlines()[0])


def cov(n, of):
    mods = sorted(p.stem for p in (W / "src/tests").glob("test_*.py"))
    sec = {}
    for r in (HERE / "tests.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        c = r.split("\t")
        sec[c[0].split("/")[-1][:-3]] = float(c[4]) if len(c) > 4 and c[4].replace(".", "").isdigit() else 5
    mods.sort(key=lambda m: -sec.get(m, 5))
    bins = [[0.0, []] for _ in range(of)]
    for m in mods:
        b = min(bins, key=lambda b: b[0])
        b[0] += sec.get(m, 5) + 1
        b[1].append(m)
    mine = bins[n][1]
    (OUT / "cov").mkdir(exist_ok=True)

    def one(i, m):
        d = copy(i)
        cd = W / "cov" / m
        cd.mkdir(parents=True, exist_ok=True)
        rc, out = box(d, [PY, str(HERE / "covrun.py"), str(OUT / "cov" / (m + ".json")), "tests." + m], 1200,
                      {"PYTHONPATH": f"{HERE / 'cov2'}:{d}", "COV_SRC": str(d), "COV_OUT": str(cd)})
        ch = {}
        for f in cd.glob("*.cov"):
            ctx = f.stem.split("@", 1)[1]
            for ln in f.read_text(errors="replace").splitlines():
                a, _, b = ln.rpartition(":")
                if b.isdigit():
                    ch.setdefault(ctx, {}).setdefault(a, set()).add(int(b))
        p = OUT / "cov" / (m + ".json")
        if not p.exists():
            print("НЕТ ОТВЕТА", m, rc, out[-1500:], flush=True)
            return
        j = json.loads(p.read_text())
        for ctx, by in ch.items():
            for t in ([ctx] if ctx in j["tests"] else [x for x in j["tests"] if x.endswith(ctx)] or []):
                c = j["tests"][t].setdefault("c", {})
                for f, ls in by.items():
                    c[f] = sorted(set(c.get(f, [])) | ls)
        p.write_text(json.dumps(j))
        bad = {k: v for k, v in j["tests"].items() if v["r"] not in ("ok", "skip")}
        print(m, "тестов", len(j["tests"]), "пропусков", sum(v["r"] == "skip" for v in j["tests"].values()), "красных", len(bad), flush=True)
        for k, v in bad.items():
            print("  КРАСНЫЙ", k, v.get("msg", "")[-400:].replace("\n", " | "), flush=True)
    pool(mine, one, max(2, JOBS // 2))


def plan(src):
    import ast
    import gzip
    T, dur, bad, lines, clsl, skip = [], {}, set(), {}, {}, set()
    imp = {}
    for p in sorted(glob.glob(src + "/**/*.json", recursive=True)):
        j = json.loads(Path(p).read_text())
        for t, v in j["tests"].items():
            if v["r"] == "skip":
                skip.add(t)
                continue
            if v["r"] != "ok":
                bad.add(t)
                continue
            T.append(t)
            dur[t] = max(v.get("s", 0.01), 0.005)
            c = {f: set(l) for f, l in v.get("c", {}).items()}
            for f, l in j["cls"].get(t.rsplit(".", 1)[0], {}).items():
                c.setdefault(f, set()).update(l)
            lines[t] = c
        for f, l in j["imp"].items():
            imp.setdefault(f, set()).update(l)
    T.sort()
    ix = {t: i for i, t in enumerate(T)}
    by = {}
    size = {}
    for t, c in lines.items():
        size[t] = sum(len(l) for l in c.values())
        for f, l in c.items():
            for x in l:
                by.setdefault((f, x), []).append(ix[t])
    # строки функций, где стоит имя константы модуля
    M = json.loads((OUT / "m.json").read_text())
    root = W / "src"
    uses = {}
    for p in [*root.glob("app/**/*.py"), root / "tools/upstream.py"]:
        f = p.relative_to(root).as_posix()
        for x in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            nm = x.id if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load) else x.attr if isinstance(x, ast.Attribute) else None
            if nm:
                uses.setdefault(nm, set()).add((f, x.lineno))
    res = []
    none = 0
    for m in M:
        s = set()
        if m["k"] == "const":
            for key in uses.get(m["name"], ()):
                s.update(by.get(key, ()))
        else:
            for x in range(m["l"], min(m["l2"], m["l"] + 40) + 1):
                s.update(by.get((m["f"], x), ()))
            if not s and m["infn"]:
                s.update(by.get((m["f"], m["st"]), ()))
        if not s:
            none += 1
            res.append({"id": m["id"], "t": [], "imp": int(m["st"] in imp.get(m["f"], ()))})
            continue
        cl = {}
        for i in s:
            cl.setdefault(T[i].rsplit(".", 1)[0], []).append(i)
        first, rest = [], []
        for c, ids in cl.items():
            ids.sort(key=lambda i: (dur[T[i]] > 2, size[T[i]]))
            first.append(ids[0])
            rest.append((sum(dur[T[i]] for i in ids[1:]) / max(1, len(ids) - 1), ids[1:]))
        first.sort(key=lambda i: dur[T[i]])
        rest.sort(key=lambda r: r[0])
        res.append({"id": m["id"], "t": first + [i for _, r in rest for i in r], "nf": len(first)})
    with gzip.open(OUT / "plan.json.gz", "wt") as f:
        json.dump({"T": T, "dur": [dur[t] for t in T], "size": [size[t] for t in T], "m": res, "bad": sorted(bad), "skip": sorted(skip)}, f)
    tot = sorted(sum(dur[T[i]] for i in r["t"]) for r in res if r["t"])
    print("тестов", len(T), "красных", len(bad), "пропущено", len(skip), "поломок", len(M), "без теста", none)
    print("секунд на поломку, если не заметит никто: половина", tot[len(tot) // 2], "9/10", tot[len(tot) * 9 // 10], "всего часов", sum(tot) / 3600)
    nocov = [t for t in T if not lines[t]]
    print("тестов, не выполняющих app:", len(nocov))
    (OUT / "nocov.txt").write_text("\n".join(nocov))


def load():
    import gzip
    P = json.loads(gzip.open(W / "plan/plan.json.gz", "rt").read())
    M = {m["id"]: m for m in json.loads((W / "plan/m.json").read_text())}
    return P, M


def apply(d, m):
    p, o = d / m["f"], W / "src" / m["f"]
    raw = o.read_bytes()
    new = raw[:m["a"]] + m["new"].encode() + raw[m["b"]:]
    if m["f"].endswith(".py"):
        try:
            compile(new, m["f"], "exec", dont_inherit=True)
        except (SyntaxError, ValueError):
            return False
    p.write_bytes(new)
    return True


def restore(d, m):
    p, o = d / m["f"], W / "src" / m["f"]
    p.write_bytes(o.read_bytes())
    st = o.stat()
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))


def mut(n, of):
    P, M = load()
    T, dur = P["T"], P["dur"]
    CAP = float(os.environ.get("YACAP", "150"))
    only = os.environ.get("YAONLY")
    away = set(json.loads((HERE / "unsure.json").read_text())) if os.environ.get("YASKIP") else set()       # красные сами по себе
    ids = [r for r in P["m"] if r["t"]]
    if only:
        want = set(json.loads(Path(only).read_text()))
        ids = [r for r in ids if r["id"] in want]
    mine = [r for k, r in enumerate(ids) if k % of == n]
    end = time.time() + float(os.environ.get("YASEC", "18000"))
    f = open(OUT / f"mut-{n}.jsonl", "a")
    lock = threading.Lock()
    cnt = {"red": 0, "green": 0, "hang": 0, "flake": 0, "left": 0}

    def one(i, r):
        if time.time() > end:
            cnt["left"] += 1
            return
        d, m = copy(i), M[r["id"]]
        names, s, cut = [], 0.0, 0
        for x in r["t"]:
            if T[x] in away:
                continue
            if s + dur[x] > CAP and names:
                cut += 1
                continue
            s += dur[x]
            names.append(T[x])
        if not apply(d, m):
            with lock:
                f.write(json.dumps({"id": m["id"], "v": "bad"}) + "\n")
            return
        fl = []
        try:
            while True:
                a = runtests(d, names, 30 + s * 3)
                if not a["bad"]:
                    v = "green"
                    break
                k = a["bad"][0]
                if a.get("hang"):
                    v = "hang"
                    break
                if k[0] not in names:
                    v = "red"
                    break
                b = runtests(d, [k[0]], 60 + dur[T.index(k[0])] * 5)
                if b["bad"]:
                    v = "red"
                    break
                fl.append(k)          # второй раз зелёный: сорвался сам
                names.remove(k[0])
                if len(fl) > 4 or not names:
                    v = "green"
                    break
        finally:
            restore(d, m)
        with lock:
            cnt[v] += 1
            cnt["flake"] += len(fl)
            f.write(json.dumps({"id": m["id"], "v": v, "by": a["bad"][0] if a["bad"] else None, "n": len(names), "cut": cut, "s": a["s"],
                                "fl": fl}, ensure_ascii=False) + "\n")
            f.flush()
            z = sum(cnt.values())
            if z % 100 == 0:
                print(time.strftime("%H:%M:%S"), z, "из", len(mine), cnt, flush=True)
    pool(mine, one)
    print("итог", cnt, flush=True)


def rest(n, of):
    """Каждая поломка списка /w/plan/rest.json — против всех файлов тестов, до первого подтверждённого красного."""
    M = json.loads((W / "plan/rest.json").read_text())
    mods = sorted("tests." + p.stem for p in (W / "src/tests").glob("test_*.py"))
    if os.environ.get("YAMODS"):
        mods = ["tests." + x for x in os.environ["YAMODS"].split(",")]
    hint = json.loads((HERE / "modsec.json").read_text()) if (HERE / "modsec.json").exists() else {}
    mine = [m for k, m in enumerate(M) if k % of == n]
    f = open(OUT / f"rest-{n}.jsonl", "a")
    end = time.time() + float(os.environ.get("YASEC", "19000"))
    skipt = {"tests.test_v127_ch2.KernelPathTest.test_no_panel_no_names"}
    if os.environ.get("YASKIP"):
        skipt |= set(json.loads((HERE / "unsure.json").read_text()))
    for m in mine:
        if time.time() > end:
            f.write(json.dumps({"id": m["id"], "v": "left"}) + "\n")
            continue
        d, t0 = copy("r"), time.time()
        if not apply(d, m):
            f.write(json.dumps({"id": m["id"], "v": "bad"}) + "\n")
            continue
        found, fl, lock = [], [], threading.Lock()
        # сперва файлы, где говорят об этом коде, и быстрые
        stem = Path(m["f"]).stem
        order = sorted(mods, key=lambda x: hint.get(x, 5))

        def one(i, x):
            if found:
                return
            a = runtests(d, [x], 900, True, tag=str(i))
            bad = [b for b in a["bad"] if b[0] not in skipt]
            if not bad:
                return
            names = [b[0] for b in bad if b[0].startswith("tests.")][:3]
            for _ in range(2):
                b = runtests(d, names or [x], 400, True, tag=str(i))
                if not [z for z in b["bad"] if z[0] not in skipt]:
                    with lock:
                        fl.append(bad[0][0])
                    return
            with lock:
                found.append([bad[0][0], bad[0][2][-200:]])
        pool(order, one)
        restore(d, m)
        f.write(json.dumps({"id": m["id"], "v": "red" if found else "green", "by": found[:1], "fl": fl, "s": round(time.time() - t0)}, ensure_ascii=False) + "\n")
        f.flush()
        print(time.strftime("%H:%M:%S"), m["id"], m["f"], m.get("l"), "красный " + found[0][0] if found else "ЗЕЛЁНЫЙ", round(time.time() - t0), flush=True)


def rep(n, of, name, times):
    """Один тест много раз под нагрузкой: сколько красных и какими словами."""
    f = open(OUT / f"rep-{n}.jsonl", "a")
    lock = threading.Lock()

    def one(i, k):
        a = runtests(copy(i), [name], 300, True)
        with lock:
            f.write(json.dumps({"t": name, "bad": a["bad"], "s": a["s"]}, ensure_ascii=False) + "\n")
            f.flush()
            if a["bad"]:
                print(a["bad"][0][0], a["bad"][0][2][-600:].replace("\n", " | "), flush=True)
    pool(range(times), one)


def solo(n, of):
    """Тесты, которые ещё ни одной поломки не поймали: каждому — его собственные поломки (сперва те, что видит меньше тестов)."""
    P, M = load()
    T, dur = P["T"], P["dur"]
    seen = set(json.loads((W / "plan/killers.json").read_text()))
    per = {}
    for r in P["m"]:
        for x in r["t"]:
            per.setdefault(x, []).append((len(r["t"]), r["id"]))
    todo = [x for x in range(len(T)) if T[x] not in seen]
    mine = [x for k, x in enumerate(todo) if k % of == n]
    f = open(OUT / f"solo-{n}.jsonl", "a")
    lock = threading.Lock()
    K, LIM = int(os.environ.get("YAK", "60")), float(os.environ.get("YALIM", "400"))
    end = time.time() + float(os.environ.get("YASEC", "18000"))

    def one(i, x):
        if time.time() > end:
            return
        d, t0, tried, hit = copy(i), time.time(), 0, None
        c = sorted(per.get(x, []))
        # половина — самые «свои», половина — вразброс по всему, что тест выполняет
        step = max(1, len(c) // max(1, K // 2))
        order = c[:K // 2] + c[K // 2::step][:K // 2]
        for _, mid in order:
            if time.time() - t0 > LIM:
                break
            if not apply(d, M[mid]):
                continue
            tried += 1
            try:
                a = runtests(d, [T[x]], 40 + dur[x] * 4)
            finally:
                restore(d, M[mid])
            if a["bad"]:
                hit = [mid, a["bad"][0][1]]
                break
        with lock:
            f.write(json.dumps({"t": T[x], "tried": tried, "of": len(c), "hit": hit}) + "\n")
            f.flush()
    pool(mine, one)
    print("тестов", len(mine), flush=True)


COND = {
    "load": ({}, []),
    "one": ({}, ["taskset", "-c", "0"]),
    "tz-in": ({"TZ": "Asia/Kolkata"}, []), "tz-us": ({"TZ": "America/New_York"}, []), "tz-sg": ({"TZ": "Asia/Singapore"}, []),
    # часы: последняя минута суток, месяца и года; 29 февраля; перевод часов; понедельник
    "day": ({}, ["faketime", "-f", "@2026-12-30 23:59:50"]), "year": ({}, ["faketime", "-f", "@2026-12-31 23:59:50"]),
    "leap": ({}, ["faketime", "-f", "@2028-02-29 12:00:00"]), "jan31": ({}, ["faketime", "-f", "@2027-01-31 12:00:00"]),
    "dst": ({"TZ": "Europe/Berlin"}, ["faketime", "-f", "@2027-03-28 01:59:50"]), "far": ({}, ["faketime", "-f", "@2031-06-15 12:00:00"]),
    "c": ({"LANG": "C", "LC_ALL": "C"}, []), "home": ({"HOME": "/nonexistent"}, []),
}


def flake(n, of, times):
    mods = sorted(p.stem for p in (W / "src/tests").glob("test_*.py"))
    f = open(OUT / f"flake-{n}.jsonl", "a")
    lock = threading.Lock()
    what = os.environ.get("YACOND", "load").split(",")
    jobs = [(m, k, c) for c in what for k in range(times) for m in mods]
    mine = [j for k, j in enumerate(jobs) if k % of == n]

    def one(i, j):
        d = copy(i)
        env, pre = COND[j[2]]
        a = runtests(d, ["tests." + j[0]], 1500, True, env, pre)
        with lock:
            f.write(json.dumps({"m": j[0], "k": j[1], "c": j[2], "bad": a["bad"], "n": a["n"], "s": a["s"]}, ensure_ascii=False) + "\n")
            f.flush()
            if a["bad"]:
                print(j, [b[0] for b in a["bad"]], a["bad"][0][2][-300:].replace("\n", " | "), flush=True)
    pool(mine, one)


c, *a = sys.argv[1:]
if c == "cov":
    cov(int(a[0]), int(a[1]))
elif c == "plan":
    plan(a[0])
elif c == "mut":
    mut(int(a[0]), int(a[1]))
elif c == "self":
    names = [x for k, x in enumerate(json.loads((W / "plan/self.json").read_text())) if k % int(a[1]) == int(a[0])]
    f, lock = open(OUT / f"self-{a[0]}.jsonl", "a"), threading.Lock()

    def alone(i, x):
        """Тест, поймавший поломку, — отдельно на целом коде: красный — его «поймано» ничего не стоит."""
        r = runtests(copy(i), [x], 200)
        with lock:
            f.write(json.dumps({"t": x, "bad": r["bad"][:1], "n": r["n"]}, ensure_ascii=False) + "\n")
            f.flush()
    pool(names, alone)
elif c == "solo":
    solo(int(a[0]), int(a[1]))
elif c == "rest":
    rest(int(a[0]), int(a[1]))
elif c == "rep":
    rep(int(a[0]), int(a[1]), a[2], int(a[3]))
elif c == "flake":
    flake(int(a[0]), int(a[1]), int(a[2]))
