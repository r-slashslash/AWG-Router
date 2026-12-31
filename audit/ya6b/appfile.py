"""Файл сервера, который правит и панель (отключённый — блок решётками), и программа, которой сервер поставлен (режет по «[», дописывает в конец): что с ним делает
настоящий awg — setconf (запуск сервера) и syncconf. python3 appfile.py <код> <папка с awg, awg-quick, amneziawg-go>. Root."""
import os, subprocess, sys, tempfile, time
sys.path.insert(0, sys.argv[1]); BIN = sys.argv[2]
os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PATH=BIN + ":" + os.environ["PATH"])
from app import awgserver as A
def run(*c, inp=None): return subprocess.run(c, capture_output=True, text=True, input=inp)
def key():
    k = run("awg", "genkey").stdout.strip(); return k, run("awg", "pubkey", inp=k).stdout.strip()
go = subprocess.Popen(["amneziawg-go", "-f", "awg0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
srv = key()[0]; P = {n: key()[1] for n in "BCDE"}
def conf(off):
    return A.ServerConf(iface=[("PrivateKey", srv), ("Address", "10.8.1.0/24"), ("ListenPort", "51820")],
                        peers=[A.Peer(P[n], "", f"10.8.1.{i}/32", enabled=n not in off) for i, n in enumerate("BCD", 1)]).render()
def revoke(t, pk):
    parts = [x for x in t.split("[") if x]; parts.remove(next(x for x in parts if pk in x)); return "[" + "[".join(parts)
def add(t, pk): return t + f"[Peer]\nPublicKey = {pk}\nAllowedIPs = 10.8.1.4/32\n\n"
def nm(t):
    for n, k in P.items(): t = t.replace(k, n)
    return t
for what, off, edit in (("no one is off, B removed", "", lambda t: revoke(t, P["B"])), ("C is off, B (before him) removed", "C", lambda t: revoke(t, P["B"])), ("C is off, C himself removed", "C", lambda t: revoke(t, P["C"])),
                        ("C is off, D (after him) removed", "C", lambda t: revoke(t, P["D"])), ("D (the last) is off, E added", "D", lambda t: add(t, P["E"])), ("nobody is off, E added", "", lambda t: add(t, P["E"]))):
    d = tempfile.mkdtemp(); f = d + "/awg0.conf"; open(f, "w").write(conf(off)); os.chmod(f, 0o600)
    st = lambda: run("bash", "-c", f"awg-quick strip {f}")
    r0 = run("awg", "setconf", "awg0", "/dev/stdin", inp=st().stdout)
    new = edit(open(f).read()); open(f, "w").write(new)
    s = st(); r = run("awg", "syncconf", "awg0", "/dev/stdin", inp=s.stdout)
    live = sorted(nm(x) for x in run("awg", "show", "awg0", "allowed-ips").stdout.strip().split("\n"))
    r2 = run("awg", "setconf", "awg0", "/dev/stdin", inp=s.stdout)
    want = {"": "BCD", "C": "BD", "D": "BC"}[off]
    print(f"RESULT appfile {what}: before rc={r0.returncode}; syncconf rc={r.returncode} {nm(r.stderr.strip())[:120]!r}; live after it {live}; a fresh start (setconf) rc={r2.returncode} {nm(r2.stderr.strip())[:120]!r}; "
          f"the panel reads {[(nm(p.public_key), p.ip, 'on' if p.enabled else 'OFF') for p in A.parse(open(f).read()).peers]}")
go.kill()
