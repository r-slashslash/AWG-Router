"""Прогон поломок части 9: python3 runmut.py <папка кода> <рабочая папка> <номер> <из скольких> <куда.tsv> <код 1.26.0> [имя …]
Первая у нулевого — КОНТРОЛЬ (целый код): обязан быть зелёным на всём списке."""
import os, re, shutil, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from muts import M
src, work, i, n, out, prev = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6]
only = sys.argv[7:]
sec = {ln.split()[2]: float(ln.split()[0]) for ln in open(os.path.join(HERE, "tt.txt"))}
near = "test_v127_backup test_v127_socks6 test_v127_yu1 test_v127_ch8 test_v127_shch3 test_v121g test_checks test_v127_s32f test_v127_s32c test_old_files test_list_texts test_v127_yu2 test_v127_p1 test_v127_p2 test_v127_p2b test_v127_s32d test_v127_s32h test_rules".split()
order = near + sorted((t for t in sec if t not in near and t != "test_doh_http"), key=lambda t: sec[t])
env = {**os.environ, "AWGR_PREV_SRC": prev, "PYTHONDONTWRITEBYTECODE": "1"}
shutil.rmtree(work, True); shutil.copytree(src, work, ignore=shutil.ignore_patterns("__pycache__"))
todo = [m for m in M if m[0] in only] if only else ([("КОНТРОЛЬ", None, "", "", "целый код")] if i == 0 else []) + M[i::n]
for name, f, a, b, what in todo:
    if f:
        p = os.path.join(work, f); s = open(p).read(); assert s.count(a) == 1, name
        open(p, "w").write(s.replace(a, b))
    t0 = time.time(); res = ("ЗЕЛЁНЫЙ", "—"); reds = []
    for t in order:
        try: r = subprocess.run([sys.executable, "-m", "unittest", "-f", "tests." + t], cwd=work, env=env, capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL); bad = r.returncode
        except subprocess.TimeoutExpired: r, bad = None, 1
        if bad:
            m = re.search(r"^(?:FAIL|ERROR): (.+)$", r.stderr, re.M) if r else None; reds.append(f"{t}: {m.group(1) if m else 'завис' if not r else r.stderr.strip()[-90:]}")
            if f: break
    if reds: res = ("красный", "; ".join(reds)[:300])
    if f: open(p, "w").write(s)
    ln = f"{name}\t{f}\t{res[0]}\t{res[1]}\t{time.time() - t0:.0f} с\t{what}"
    print("RESULT mut", ln, flush=True)
    with open(out, "a") as o: o.write(ln + "\n")
