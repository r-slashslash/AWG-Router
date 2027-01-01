#!/usr/bin/env python3
"""Поддельный docker для тестов установщика этапа 2.3, части 5а (tests/test_v127_p5.py): помнит контейнеры между вызовами
(файл состояния FAKE_STATE), пишет каждый вызов строкой в DOCKER_LOG. Только то, что зовут проверяемые куски install.sh;
остановленные контейнеры видны только с -a (урок проверки Ф «остановленный — тоже»).

Образы (этап 2.5, часть 3: один образ на всё) — когда в состоянии есть ключ "images" ({Id: {"refs": [...], "arch": …}}):
один Id под несколькими именами (теги «repo:tag» и отпечатки «repo@sha256:…»), `tag`, `pull`, `build`, `image inspect`,
`ps --filter ancestor=`, `create` с образом (нет образа — отказ; точка входа, проверка здоровья и команда запоминаются) и
`image rm` по имени и по Id, с -f и без — так, как решает настоящий Docker (daemon/images/image_delete.go): по имени без -f —
снять это имя (единственное имя образа, которым пользуется контейнер, — отказ); по Id без -f — отказ, если у образа имена в
нескольких хранилищах или им пользуется контейнер; по Id с -f — работающий контейнер — отказ, иначе все имена прочь и образ
прочь. Без ключа "images" — как раньше (любой образ «sha256:new»): старые тесты этого не видят.

Сборка старым сборщиком (решения Ч, часть 4, Ч4а.06) — DOCKER_BUILDKIT=0 и BUILD_LEAVES=1: шаги сборки остаются образами без
имени ("parent" — на чём стоит шаг), скачанная основа — образом с одним отпечатком; образ, на котором стоит другой, не удаляется;
сборка не прошла без --force-rm — остаётся и контейнер упавшего шага, он держит образ под собой. NO_BUILDX=1 — старый сборщик сразу.

`docker compose up --force-recreate` панели (исправления Я, чат 6б) — когда в состоянии есть ключ "compose": как настоящий Compose 5.8
на стенде проверки Я (Я8а.17): остаток оборванной замены `<12 знаков>_awg-router` рядом с работающей панелью — отказ «имя занято», и она
остановлена; рядом с остановленной — код 0, а новая создана и не запущена. "refuses": N — первые N раз отказ до первого изменения (нет места);
"broken": [Id] — образ, который не запускается: прежней уже нет, новая «created»; "silent": [Id] — запустилась и молчит (нет status.json)."""
import hashlib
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


IMG = S.get("images")                 # None — образов подделка не помнит (как до этапа 2.5)
# опции docker create / run со значением отдельным словом и флаги без значения: чтобы найти, где имя образа
VALUED = {"--name", "--restart", "--log-driver", "--entrypoint", "--device", "-p", "-v", "--sysctl", "--network", "-e",
          "--label", "--cap-add", "-w", "--user", "--ip", "--hostname", "--add-host", "--mount"}
FLAGS = {"--no-healthcheck", "--rm", "-d", "-t", "-i", "-it", "--init", "--privileged", "--read-only"}


def err(text, rc=1):
    sys.stderr.write(text + "\n")
    save()
    sys.exit(rc)


def norm(ref):
    """Имя образа так, как его хранит Docker: без тега — «:latest»; отпечаток — как есть."""
    if "@" in ref:
        return ref
    last = ref.rsplit("/", 1)[-1]
    return ref if ":" in last else ref + ":latest"


def repo_of(ref):
    return ref.split("@", 1)[0] if "@" in ref else ref.rsplit(":", 1)[0]


def is_id(x):
    return x.startswith("sha256:") or (re.fullmatch(r"[0-9a-f]{12,64}", x) is not None)


def find_image(x):
    """Id образа по имени или по Id (и по началу Id) — или None."""
    if IMG is None:
        return None
    if is_id(x):
        h = x[7:] if x.startswith("sha256:") else x
        for i in IMG:
            if i[7:].startswith(h):
                return i
        return None
    n = norm(x)
    return next((i for i, v in IMG.items() if n in v["refs"]), None)


def new_image(refs, seed):
    i = "sha256:" + hashlib.sha256(seed.encode()).hexdigest()
    for v in IMG.values():                # имя переходит к новому образу
        v["refs"] = [r for r in v["refs"] if r not in refs]
    IMG.setdefault(i, {"refs": [], "arch": os.environ.get("IMG_ARCH", "amd64")})
    IMG[i]["refs"] = sorted(set(IMG[i]["refs"]) | set(refs))
    return i


def single_reference(refs):
    """isSingleReference Docker: не больше одного тега, и отпечатки — только того же хранилища, что тег."""
    if len(refs) <= 1:
        return len(refs) == 1
    tags = [r for r in refs if "@" not in r]
    canon = {repo_of(r) for r in refs if "@" in r}
    if len(tags) > 1:
        return False
    one = tags[0] if tags else refs[0]
    return len(canon) == 1 and repo_of(one) in canon


def users(i, running=None):
    return [n for n, c in C.items() if c.get("image") == i and (running is None or (c.get("status") == "running") == running)]


def image_rm(x, force):
    i = find_image(x)
    if i is None:
        err(f"Error response from daemon: No such image: {x}")
    refs = IMG[i]["refs"]
    if not is_id(x):
        n = norm(x)
        if not force and single_reference(refs) and users(i):
            err(f"Error response from daemon: conflict: unable to remove repository reference \"{x}\" (must force)")
        refs.remove(n)
        if refs:
            return
    elif any(v.get("parent") == i for v in IMG.values()):
        err(f"Error response from daemon: conflict: unable to delete {i[7:19]} (cannot be forced) - image has dependent child images")
    elif single_reference(refs):
        if users(i, True) or (not force and users(i, False)):
            err(f"Error response from daemon: conflict: unable to delete {i[7:19]} - image is being used by a container")
        refs.clear()
    # imageDeleteHelper: жёсткий конфликт — работающий контейнер; без -f ещё имена и остановленный контейнер
    if users(i, True):
        err(f"Error response from daemon: conflict: unable to delete {i[7:19]} (cannot be forced) - image is being used by running container")
    if not force and refs:
        err(f"Error response from daemon: conflict: unable to delete {i[7:19]} (must be forced) - image is referenced in multiple repositories")
    if not force and users(i, False):
        err(f"Error response from daemon: conflict: unable to delete {i[7:19]} (must be forced) - image is being used by stopped container")
    del IMG[i]


def cid(name):
    c = C[name]
    if "id" not in c:
        c["id"] = hashlib.sha256(("c:" + name).encode()).hexdigest()
    return c["id"]


def by_name_or_id(x):
    if x in C:
        return x
    return next((n for n in C if cid(n).startswith(x)), None) if re.fullmatch(r"[0-9a-f]{12,64}", x) else None


def fmt_container(name, fmt):
    c = C[name]
    fmt = re.sub(r'\{\{index \.Config\.Labels "([^"]*)"\}\}', lambda m: c.get("labels", {}).get(m.group(1), ""), fmt)
    rep = {"{{.Id}}": cid(name), "{{.Image}}": c.get("image", "sha256:img"),
           "{{.State.Running}}": "true" if c.get("status") == "running" else "false",
           "{{.State.Status}}": c.get("status", ""), "{{.Name}}": "/" + name}
    for k, v in rep.items():
        fmt = fmt.replace(k, v)
    return fmt


cmd = args[0] if args else ""
if cmd == "image" and args[1:2] in (["rm"], ["remove"]):
    cmd, args = "rmi", ["rmi"] + args[2:]
if cmd == "image" and args[1:2] == ["ls"]:
    cmd, args = "images", ["images"] + args[2:]
if cmd == "container" and args[1:2] == ["rm"]:
    cmd, args = "rm", ["rm"] + args[2:]

if IMG is not None and cmd == "rmi":
    force = "-f" in args or "--force" in args
    rc = 0
    for x in [a for a in args[1:] if not a.startswith("-")]:
        try:
            image_rm(x, force)
        except SystemExit as e:
            rc = e.code or 1
    save()
    sys.exit(rc)
elif IMG is not None and cmd == "image" and args[1:2] == ["inspect"]:
    x = args[-1]
    i = find_image(x)
    if i is None:
        err(f"Error: No such image: {x}")
    fmt = opt("-f") or opt("--format") or ""
    if "{{.Id}}" in fmt:
        out(i + "\n")
    elif "Architecture" in fmt:
        out(IMG[i].get("arch", "amd64") + "\n")
    elif "RepoDigests" in fmt:
        out(" ".join(r for r in IMG[i]["refs"] if "@" in r) + "\n")
    elif "RepoTags" in fmt:
        out(" ".join(r for r in IMG[i]["refs"] if "@" not in r) + "\n")
    else:
        out(json.dumps([{"Id": i, "RepoTags": [r for r in IMG[i]["refs"] if "@" not in r]}]) + "\n")
elif IMG is not None and cmd == "tag":
    i = find_image(args[1])
    if i is None or args[1] in os.environ.get("TAG_FAILS", "").split():
        err(f"Error response from daemon: No such image: {args[1]}")
    n = norm(args[2])
    for v in IMG.values():
        if n in v["refs"]:
            v["refs"].remove(n)
    IMG[i]["refs"] = sorted(set(IMG[i]["refs"]) | {n})
    save()
elif IMG is not None and cmd == "pull":
    ref = args[-1]
    S["pulls"] = S.get("pulls", 0) + 1
    if S["pulls"] <= int(os.environ.get("PULL_CUTS", "0")):
        err("failed to copy: read tcp 192.0.2.1:41000->198.51.100.1:443: read: connection timed out")
    if ref in os.environ.get("PULL_FAILS", "").split():
        err("Error response from daemon: Get \"https://ghcr.io/v2/\": net/http: TLS handshake timeout")
    new_image([ref], "pull:" + ref)
    save()
    out(f"Status: Downloaded newer image for {ref}\n")
elif IMG is not None and cmd == "build":
    tag = opt("-t")
    classic = os.environ.get("DOCKER_BUILDKIT") == "0" or os.environ.get("NO_BUILDX") == "1"
    if classic and os.environ.get("BUILD_LEAVES") == "1":
        base = new_image(["golang@sha256:" + "9" * 64], "base:golang")
        step = new_image([], "step:1")
        IMG[step]["parent"] = base
        step2 = new_image([], "step:2")
        IMG[step2]["parent"] = step
        if os.environ.get("BUILD_FAILS") == "1" and "--force-rm" not in args:      # шаг не прошёл — его контейнер остаётся
            C["failed_step"] = {"status": "exited", "image": step2}
            save()
    if os.environ.get("BUILD_FAILS") == "1" or (not classic and os.environ.get("BUILDKIT_FAILS") == "1"):
        err("ERROR: failed to solve")
    S["builds"] = S.get("builds", 0) + 1
    new_image([norm(tag)], f"build:{S['builds']}:{tag}")
    save()
elif IMG is not None and cmd == "info":
    fmt = opt("-f") or opt("--format") or ""
    if "Architecture" in fmt:
        out(os.environ.get("HOST_ARCH", "x86_64") + "\n")
    elif "DockerRootDir" in fmt:
        out("/var/lib/docker\n")
elif IMG is not None and cmd == "images":
    if "{{.Tag}}" in (opt("--format") or ""):              # image ls -a --no-trunc --format '{{.ID}} {{.Tag}}'
        if os.environ.get("LS_FAILS") == "1":
            err("Cannot connect to the Docker daemon")
        for i, v in IMG.items():
            for t in [r.rsplit(":", 1)[1] for r in v["refs"] if "@" not in r] or ["<none>"]:
                out(f"{i} {t}\n")
        sys.exit(0)
    name = next((a for a in args[1:] if not a.startswith("-")), None)
    for i, v in IMG.items():
        if name is None or any(repo_of(r) == name for r in v["refs"]):
            out((i if "--no-trunc" in args else i[7:19]) + "\n")
elif cmd == "ps":
    allc = "-a" in args or "-aq" in args
    net = anc = None
    for a in args:
        if a.startswith("network="):
            net = a.split("=", 1)[1]
        if a.startswith("ancestor="):
            anc = a.split("=", 1)[1]
    for n, c in C.items():
        if not allc and c.get("status") != "running":
            continue
        if net and net not in c.get("nets", []):
            continue
        if anc is not None and IMG is not None and c.get("image") != find_image(anc):
            continue
        out(n + "\n")
elif cmd == "inspect" or (cmd == "container" and args[1:2] == ["inspect"]):
    name = args[-1]
    c = C.get(name)
    if c is None:
        # «docker inspect ИМЯ» без вида отвечает и образом с этим именем — как настоящий (Ч4б.03: образ amnezia-awg2 есть всегда,
        # и проверка «контейнера нет» этой командой не срабатывала никогда); «docker container inspect» — только контейнером
        if cmd == "inspect" and IMG is not None and find_image(name) is not None:
            out("\n" if opt("-f") else "[{}]\n")
            sys.exit(0)
        sys.exit(1)
    fmt = opt("-f") or ""
    if cmd == "container":
        if fmt and (IMG is not None or fmt == "{{.State.Running}}" or "Labels" in fmt):
            out(fmt_container(name, fmt) + "\n")
        sys.exit(0)
    if "exit=" in fmt:
        out(f"{c.get('status')} exit=0 \n")
    elif ".State.Status" in fmt:
        out(c.get("status", "") + "\n")
    elif "RestartPolicy" in fmt:
        out(c.get("policy", "no") + "\n")
    elif "NetworkSettings.Networks" in fmt:
        out("".join(x + " " for x in c.get("nets", [])) + "\n")
    elif ".HostConfig.PortBindings" in fmt:
        out("".join(x + " " for x in c.get("ports", {})) + "\n")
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
    n = by_name_or_id(args[-1]) if IMG is not None else args[-1]
    if n not in C:
        err(f"Error response from daemon: No such container: {args[-1]}")
    if C[n].get("status") == "running" and "-f" not in args:          # как настоящий: работающий — только с -f (Я13б.09)
        err(f"Error response from daemon: cannot remove container \"{n}\": container is running: stop the container before removing or force remove")
    C.pop(n)
    save()
elif cmd == "cp":
    src, dst = args[1], args[2]
    name, path = src.split(":", 1)
    if name in C and path == "/tmp/awg-quick.log" and os.environ.get("QUICK_LOG"):       # что сказал awg-quick в своём контейнере
        with open(dst, "w") as f:
            f.write(os.environ["QUICK_LOG"])
        sys.exit(0)
    d = os.path.join(os.path.dirname(ST), "files", name)
    if name not in C or not os.path.isdir(d) or path != "/opt/amnezia/awg/.":        # не любой путь: файлы сервера — здесь
        err(f"Error response from daemon: Could not find the file {path} in container {name}")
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
    if "ip link show awg0" in " ".join(args):              # AWG_DOWN — образы, на которых сервер не поднимается
        sys.exit(0 if os.environ.get("AWG_UP", "1") == "1" and c.get("image") not in os.environ.get("AWG_DOWN", "").split() else 1)
    if "cat" in " ".join(args):
        out(c.get("conf", "") + "\n")
    sys.exit(0)
elif cmd == "network":
    sub = args[1]
    if sub == "inspect":
        if os.environ.get("NET_THERE") != "1":
            sys.exit(1)
        out("link\n")
        sys.exit(0)
    name = args[-1]
    net = args[-2]
    if name not in C:
        sys.exit(1)
    nets = C[name].setdefault("nets", [])
    if sub == "connect" and net in os.environ.get("CONNECT_FAILS", "").split():
        err("Error response from daemon: Address already in use")
    if sub == "connect" and net not in nets:
        nets.append(net)
    if sub == "disconnect" and net in nets:
        nets.remove(net)
    save()
elif cmd == "compose" and "up" in args and "compose" in S:
    K, me = S["compose"], "awg-router"
    rest = [n for n in C if re.fullmatch(r"[0-9a-f]{12}_awg-router", n)]
    K.setdefault("seen", []).append({n: dict(c) for n, c in C.items() if me in n})      # что было в миг запуска
    new = {"status": "created", "policy": "unless-stopped", "image": find_image("awg-router:latest")}
    if K.get("refuses", 0) > 0:
        K["refuses"] -= 1
        err("Error response from daemon: no space left on device")
    if rest and C.get(me, {}).get("status") == "running":
        C[me]["status"] = "exited"
        err(f'Error response from daemon: Conflict. The container name "/{me}" is already in use')
    for n in [me, *rest]:
        C.pop(n, None)
    C[me] = new
    if new["image"] in K.get("broken", []):
        err('Error response from daemon: failed to create task for container: exec: "python3": executable file not found in $PATH')
    if not rest:
        new["status"] = "running"
        if new["image"] not in K.get("silent", []):
            open("data/status.json", "w").close()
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
    if IMG is not None:
        k, pos = 1, None
        while k < len(args):
            a = args[k]
            if a in VALUED:
                k += 2
                continue
            if a.startswith("-"):
                k += 1
                continue
            pos = k
            break
        ref = args[pos] if pos else ""
        i = find_image(ref)
        if i is None:
            C.pop(name)
            err(f"Unable to find image '{ref}' locally")
        C[name].update({"image": i, "image_ref": ref, "entrypoint": opt("--entrypoint"),
                        "healthcheck": "none" if "--no-healthcheck" in args else None, "cmd": args[pos + 1:]})
    save()
elif cmd == "image":
    if args[1:2] == ["inspect"] and "-f" in args:
        out("sha256:new\n")
    sys.exit(0)
elif cmd == "tag":
    sys.exit(0)
elif cmd == "run":
    # docker run --rm … app.initserver --out /out (этап 2.5, часть 4б, Н34): INIT_WRITES=1 — пишет конфиг нового сервера в
    # папку тома /out, как модуль (существующий не трогает), и выходит с INIT_RC: «конфиг сделан, установщик оборвался»
    line = " ".join(args)
    if "app.initserver" in line and os.environ.get("INIT_WRITES") == "1":
        d = next(v.split(":")[0] for i, v in enumerate(args) if i and args[i - 1] == "-v" and v.endswith(":/out"))
        if not os.path.exists(os.path.join(d, "awg0.conf")):
            with open(os.path.join(d, "awg0.conf"), "w") as f:
                f.write("[Interface]\nListenPort = 51820\n")
        sys.exit(int(os.environ.get("INIT_RC", "0")))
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
        out(os.environ.get("OWN_OUT", "port=51820 clients=2") + "\n")
        sys.exit(0)
    if "app.movehost install" in line:
        if os.environ.get("INSTALL_RC", "0") != "0":
            out("awg0 did not come up\n")
            sys.exit(1)
        out("port=51820 clients=2" + (" off" if "--off" in line else "") + "\n")
        sys.exit(0)
    if "app.leave --start" in line:
        name = args[-1]
        if name not in C or name in os.environ.get("START_FAILS", "").split():        # как app.leave: остался остановленным — код 3
            sys.exit(3)
        C[name]["status"] = "running"
        save()
        sys.exit(0)
    if "app.leave --host" in line:
        out("stopped the host server\n")
        sys.exit(int(os.environ.get("LEAVE_RC", "0")))
    sys.exit(0)
sys.exit(0)
