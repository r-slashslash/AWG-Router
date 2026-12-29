"""Что за пакет приходит на awgr1 в test_no_panel_no_names на машине GitHub: сам файл тестов, `seen(ex, b"")` заменён на запись пакетов."""
import json, subprocess, sys
from pathlib import Path
src = Path(sys.argv[1]) / "tests/dns_path_check.py"
t = src.read_text(encoding="utf-8")
assert t.count('int(seen(ex, b""))') == 1
new = t.replace('int(seen(ex, b""))', 'len(PK(ex))').replace("def seen(fd, tag):", '''PKS = []


def PK(fd):
    end = time.monotonic() + 0.5
    r = []
    while time.monotonic() < end:
        try:
            r.append(os.read(fd, 4096))
        except BlockingIOError:
            time.sleep(0.01)
    PKS.extend(x.hex() for x in r)
    return [x for x in r if FIX is False or b"" != x and x[0] >> 4 == 4]


FIX = "fix" in sys.argv


def seen(fd, tag):''')
i = new.rindex("print(")
new = new[:i] + 'out["PKS"] = PKS\n    ' + new[i:]
p = src.with_name("zz_nopanel.py")
p.write_text(new, encoding="utf-8")
for pre in ("", "sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; "):
    for fix in ("", "fix"):
        r = subprocess.run(["unshare", "-n", "sh", "-c", f"{pre}exec {sys.executable} {p} {fix}"], capture_output=True, text=True)
        try:
            o = json.loads(r.stdout.strip().splitlines()[-1])
            print("IPv6 выключен" if pre else "IPv6 как есть", fix or "как в тесте", "→", o.get("no panel, the server, sent on"), [x[:80] for x in o["PKS"]])
        except Exception as e:
            print("!!", e, r.stdout[-300:], r.stderr[-600:])
p.unlink()
