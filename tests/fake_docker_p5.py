#!/usr/bin/env python3
"""Поддельный docker для тестов установщика этапа 2.3, части 5а (tests/test_v127_p5.py): помнит контейнеры между вызовами
(файл состояния FAKE_STATE), пишет каждый вызов строкой в DOCKER_LOG. Только то, что зовут проверяемые куски install.sh;
остановленные контейнеры видны только с -a (урок проверки Ф «остановленный — тоже»)."""
import json
import os
import re
import shutil
import sys

ST = os.environ["FAKE_STATE"]
args = sys.argv[1:]
with open(os.environ["DOCKER_LOG"], "a") as f:
    f.write("docker " + " ".join(args) + "\n")
with open(ST) as f:
    S = json.load(f)
C = S.setdefault("containers", {})


def save():
    with open(ST, "w") as f:
        json.dump(S, f)


def out(text):
    sys.stdout.write(text)


def opt(name):
    return args[args.index(name) + 1] if name in args else None


cmd = args[0] if args else ""
if cmd == "ps":
    allc = "-a" in args or "-aq" in args
    net = None
    for a in args:
        if a.startswith("network="):
            net = a.split("=", 1)[1]
    for n, c in C.items():
        if not allc and c.get("status") != "running":
            continue
        if net and net not in c.get("nets", []):
            continue
        out(n + "\n")
elif cmd == "inspect" or (cmd == "container" and args[1:2] == ["inspect"]):
    name = args[-1]
    c = C.get(name)
    if c is None:
        sys.exit(1)
    fmt = opt("-f") or ""
    if cmd == "container":
        sys.exit(0)
    if "exit=" in fmt:
        out(f"{c.get('status')} exit=0 \n")
    elif ".State.Status" in fmt:
        out(c.get("status", "") + "\n")
    elif "RestartPolicy" in fmt:
        out(c.get("policy", "no") + "\n")
    elif "NetworkSettings.Networks" in fmt:
        out("".join(x + " " for x in c.get("nets", [])) + "\n")
    elif ".Mounts" in fmt:
        out("".join(m + "\n" for m in c.get("mounts", [])))
    elif ".Image" in fmt:
        out(c.get("image", "sha256:img") + "\n")
    else:
        out("{}\n")
elif cmd in ("start", "stop", "restart"):
    name = args[-1]
    if name not in C:
        sys.exit(1)
    if cmd == "stop":
        C[name]["status"] = "exited"
    elif name in os.environ.get("START_FAILS", "").split():
        C[name]["status"] = "exited"
        save()
        sys.exit(1)
    else:
        C[name]["status"] = "running"
    save()
elif cmd == "update":
    name = args[-1]
    if name not in C:
        sys.exit(1)
    pol = next((a.split("=", 1)[1] for a in args if a.startswith("--restart=")), None) or opt("--restart")
    C[name]["policy"] = pol
    save()
elif cmd == "rename":
    a, b = args[1], args[2]
    if a not in C or b in C or a in os.environ.get("RENAME_FAILS", "").split():
        sys.exit(1)
    C[b] = C.pop(a)
    save()
elif cmd == "rm":
    C.pop(args[-1], None)
    save()
elif cmd == "cp":
    src, dst = args[1], args[2]
    name, path = src.split(":", 1)
    d = os.path.join(os.path.dirname(ST), "files", name)
    if name not in C or not os.path.isdir(d):
        sys.exit(1)
    for x in os.listdir(d):
        shutil.copy(os.path.join(d, x), os.path.join(dst, x))
elif cmd == "port":
    c = C.get(args[1]) or {}
    p = (c.get("ports") or {}).get(args[2])
    if p:
        out(f"0.0.0.0:{p}\n")
elif cmd == "exec":
    c = C.get(args[1]) or {}
    if c.get("status") != "running":
        sys.exit(1)
    if "ip link show awg0" in " ".join(args):
        sys.exit(0 if os.environ.get("AWG_UP", "1") == "1" else 1)
    if "cat" in " ".join(args):
        out(c.get("conf", "") + "\n")
    sys.exit(0)
elif cmd == "network":
    sub = args[1]
    if sub == "inspect":
        sys.exit(0 if os.environ.get("NET_THERE") == "1" else 1)
    name = args[-1]
    net = args[-2]
    if name not in C:
        sys.exit(1)
    nets = C[name].setdefault("nets", [])
    if sub == "connect" and net not in nets:
        nets.append(net)
    if sub == "disconnect" and net in nets:
        nets.remove(net)
    save()
elif cmd == "create":
    name = opt("--name")
    if name in C:
        sys.exit(1)
    pub = opt("-p") or ""
    m = re.match(r"(\d+):(\d+)/udp", pub)
    mounts = [v.split(":")[0] for i, v in enumerate(args) if i and args[i - 1] == "-v"]
    C[name] = {"status": "created", "policy": opt("--restart") or "no", "nets": ["bridge"],
               "ports": ({f"{m.group(2)}/udp": m.group(1)} if m else {}), "mounts": mounts, "image": "sha256:new"}
    save()
elif cmd == "image":
    if args[1:2] == ["inspect"] and "-f" in args:
        out("sha256:new\n")
    sys.exit(0)
elif cmd == "tag":
    sys.exit(0)
elif cmd == "compose":
    line = " ".join(args)
    if "app.movehost check" in line:
        out(os.environ.get("CHECK_OUT", "port=51820 clients=2") + "\n")
        sys.exit(int(os.environ.get("CHECK_RC", "0")))
    if "app.movehost own" in line:
        # -v <папка>:/own — файлы сервера туда (как сделал бы модуль)
        own = next(v.split(":")[0] for i, v in enumerate(args) if i and args[i - 1] == "-v" and v.endswith(":/own"))
        if os.environ.get("OWN_RC", "0") != "0":
            out("bad config\n")
            sys.exit(1)
        with open(os.path.join(own, "awg0.conf"), "w") as f:
            f.write("[Interface]\nListenPort = 51820\n")
        out("port=51820 clients=2\n")
        sys.exit(0)
    if "app.movehost install" in line:
        out("port=51820 clients=2" + (" off" if "--off" in line else "") + "\n")
        sys.exit(0)
    if "app.leave --start" in line:
        name = args[-1]
        if name in C:
            C[name]["status"] = "running"
            save()
        sys.exit(0)
    if "app.leave --host" in line:
        out("stopped the host server\n")
        sys.exit(int(os.environ.get("LEAVE_RC", "0")))
    sys.exit(0)
sys.exit(0)
