"""gen.py <папка кода> <выход.json> — поломки кода программой: по одной правке на поломку, место и текст замены.
Виды: cond+ / cond- (условие всегда верно / неверно), and/or (часть условия выброшена), cmp (граница или знак), del (действие не
сделано), ret (вернул не то), raise (отказ не сказан), elem (строка списка пропала), kw (именованный аргумент пропал), const
(число модуля другое). Журнал (log.*) и docstring не трогаются."""
import ast
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
files = sorted([*root.glob("app/**/*.py"), root / "tools/upstream.py"])
OUT = []


def is_log(n):
    return isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and (
        (isinstance(n.func.value, ast.Name) and n.func.value.id in ("log", "logging", "logger"))
        or n.func.attr in ("debug",))


for path in files:
    rel = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8")
    raw = text.encode()
    starts = [0]
    for ln in raw.split(b"\n"):
        starts.append(starts[-1] + len(ln) + 1)
    tree = ast.parse(text)
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parents[c] = n

    def off(line, col):
        return starts[line - 1] + col

    def span(n):
        return off(n.lineno, n.col_offset), off(n.end_lineno, n.end_col_offset)

    def func_of(n):
        names, x = [], n
        infn = False
        while x in parents:
            x = parents[x]
            if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(x.name)
                infn = True
            elif isinstance(x, ast.ClassDef):
                names.append(x.name)
        return ".".join(reversed(names)) or "<модуль>", infn

    def stmt_of(n):
        x = n
        while not isinstance(x, ast.stmt):
            x = parents[x]
        return x

    def in_fstring(n):
        x = n
        while x in parents:
            x = parents[x]
            if isinstance(x, (ast.JoinedStr, getattr(ast, "TemplateStr", ast.JoinedStr))):
                return True
        return False

    def add(kind, n, new, a=None, b=None):
        if a is None:
            a, b = span(n)
        if raw[a:b].decode() == new:
            return
        if in_fstring(n) and kind not in ("elem",):
            return
        fn, infn = func_of(n)
        st = stmt_of(n) if not isinstance(n, ast.comprehension) else None
        # строки, по которым видно, что поломку выполняли: само место; для действия — вся его первая строка
        l1, l2 = n.lineno, n.end_lineno
        OUT.append({"f": rel, "l": l1, "l2": l2, "st": st.lineno if st is not None else l1, "k": kind, "a": a, "b": b, "new": new,
                    "old": raw[a:b].decode()[:200], "fn": fn, "infn": infn})

    skip = set()
    for n in ast.walk(tree):          # if __name__ == "__main__", TYPE_CHECKING
        if isinstance(n, ast.If) and isinstance(n.test, ast.Compare) and isinstance(n.test.left, ast.Name) and n.test.left.id == "__name__":
            skip |= set(ast.walk(n))
    for n in ast.walk(tree):
        if n in skip:
            continue
        if isinstance(n, (ast.If, ast.IfExp)):
            add("cond+", n.test, "True")
            add("cond-", n.test, "False")
        elif isinstance(n, ast.While) and not isinstance(n.test, ast.Constant):
            add("cond-", n.test, "False")
        elif isinstance(n, ast.comprehension):
            for t in n.ifs:
                add("cond+", t, "True")
                add("cond-", t, "False")
        if isinstance(n, ast.BoolOp):
            for v in n.values:
                add("and" if isinstance(n.op, ast.And) else "or", v, "True" if isinstance(n.op, ast.And) else "False")
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            op, par = n.ops[0], parents.get(n)
            direct = isinstance(par, (ast.If, ast.IfExp, ast.While)) and par.test is n
            sw = {ast.Lt: "<=", ast.LtE: "<", ast.Gt: ">=", ast.GtE: ">"}.get(type(op))
            if sw is None and not direct and not isinstance(par, (ast.BoolOp, ast.comprehension)):
                sw = {ast.Eq: "!=", ast.NotEq: "==", ast.In: "not in", ast.NotIn: "in", ast.Is: "is not", ast.IsNot: "is"}.get(type(op))
            if sw:
                a, b = off(n.left.end_lineno, n.left.end_col_offset), off(n.comparators[0].lineno, n.comparators[0].col_offset)
                mid = raw[a:b].decode()
                src = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=", ast.In: "in",
                       ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}[type(op)]
                if mid.count(src) == 1 and "#" not in mid:
                    add("cmp", n, mid.replace(src, sw), a, b)
        if isinstance(n, ast.Expr) and isinstance(n.value, (ast.Call, ast.Await, ast.Yield)) and not is_log(n.value):
            add("del", n, "pass")
        elif isinstance(n, ast.AugAssign):
            add("del", n, "pass")
        elif isinstance(n, ast.Assign) and all(isinstance(t, (ast.Attribute, ast.Subscript)) for t in n.targets) and func_of(n)[1]:
            add("del", n, "pass")
        elif isinstance(n, ast.Delete):
            add("del", n, "pass")
        elif isinstance(n, (ast.Continue, ast.Break)):
            add("del", n, "pass")
        elif isinstance(n, ast.Raise) and func_of(n)[1]:
            add("raise", n, "pass")
        elif isinstance(n, ast.Return) and n.value is not None:
            v = n.value
            if isinstance(v, ast.Constant) and isinstance(v.value, bool):
                add("ret", v, str(not v.value))
            elif not (isinstance(v, ast.Constant) and v.value is None):
                add("ret", v, "None")
        if isinstance(n, ast.List) and len(n.elts) >= 2 and isinstance(n.ctx, ast.Load) and func_of(n)[1]:
            for i, e in enumerate(n.elts):
                if not isinstance(e, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Starred)):
                    continue
                if i + 1 < len(n.elts):
                    a, b = span(e)[0], span(n.elts[i + 1])[0]
                else:
                    a, b = span(n.elts[i - 1])[1], span(e)[1]
                add("elem", e, "", a, b)
        if isinstance(n, ast.Call) and func_of(n)[1] and not is_log(n):
            for i, kw in enumerate(n.keywords):
                if kw.arg is None:
                    continue
                items = sorted([*n.args, *n.keywords], key=lambda z: (z.lineno, z.col_offset))
                j = items.index(kw)
                if j > 0:
                    a, b = span(items[j - 1])[1], span(kw)[1]
                elif len(items) > 1:
                    a, b = span(kw)[0], span(items[1])[0]
                else:
                    a, b = span(kw)
                add("kw", kw, "", a, b)
        if isinstance(n, ast.Assign) and parents[n] is tree and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                and isinstance(n.value, ast.Constant) and type(n.value.value) in (int, float):
            add("const", n.value, repr(n.value.value * 3 + 1))
            OUT[-1]["name"] = n.targets[0].id
    # проверка: каждая поломка — разбираемый код
good, bad = [], 0
cache = {}
seen = set()
for m in OUT:
    raw = cache.setdefault(m["f"], (root / m["f"]).read_bytes())
    key = (m["f"], m["a"], m["b"], m["new"])
    if key in seen:
        continue
    seen.add(key)
    s = raw[:m["a"]] + m["new"].encode() + raw[m["b"]:]
    try:
        if "--fast" not in sys.argv:
            compile(s, m["f"], "exec")
    except (SyntaxError, ValueError):
        bad += 1
        continue
    good.append(m)
for i, m in enumerate(good):
    m["id"] = i
Path(sys.argv[2]).write_text(json.dumps(good, ensure_ascii=False), encoding="utf-8")
from collections import Counter
print(len(good), "поломок; не разбираются", bad, Counter(m["k"] for m in good))
