"""Кто держит UDP-порт обратного выхода на хосте, раз в 0,2 с: строка — только когда меняется.  pwatch.py <порт> <секунд>
Сокет туннеля WireGuard — в ядре, процесса у него нет: рядом — сколько сетей (netns) живо и сколько ссылок держат сети Docker."""
import glob, os, subprocess, sys, time
port, end, last = sys.argv[1], time.time() + float(sys.argv[2]), None
def run(*a):
    try: return subprocess.run(a, capture_output=True, text=True, timeout=5).stdout
    except Exception as e: return f"?{type(e).__name__}"
def nets():
    s = {}
    for p in glob.glob("/proc/[0-9]*/ns/net"):
        try: s.setdefault(os.readlink(p), []).append(open(p.rsplit("/", 2)[0] + "/comm").read().strip())
        except OSError: pass
    return s
while time.time() < end:
    busy = "busy" if run("ss", "-Huan", f"sport = :{port}").strip() else "free"
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net").strip()
    try: ns = os.readlink(f"/proc/{pid}/ns/net") if pid not in ("", "0") else "none"
    except OSError: ns = "none"
    now = (busy, ns)
    if now != last:
        n = nets()
        me = os.readlink("/proc/1/ns/net")
        others = {k[5:-1]: "+".join(sorted(set(v)))[:60] for k, v in n.items() if k != me}
        mnt = len(os.listdir("/run/docker/netns")) if os.path.isdir("/run/docker/netns") else 0
        print(f"pw {time.time():.2f} port={busy} router_net={ns[5:-1] if ns != 'none' else ns} live={others} docker_mounts={mnt}", flush=True)
        last = now
    time.sleep(0.2)
