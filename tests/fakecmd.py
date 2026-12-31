"""Общая подделка команд сервера и Docker для юнит-тестов (проверка Я, Я13б.14): **отказывает там же, где настоящие**.

Подделка, которая на всё отвечает «готово», не видит пропавшего `check=False`: панель много раз за проход убирает то, чего может
не быть, настоящая команда отвечает на это кодом 1 или 2, и без `check=False` у людей обрывался бы каждый проход, а тесты были бы
зелёными. Здесь:
  * `Net` — одна сеть (контейнера, маршрутизатора, хоста): таблицы nft, интерфейсы, ip rule, маршруты. «Удалить то, чего нет»,
    «добавить то, что есть» — код не 0; `nft -f` — всё или ничего; `ip -force -batch` — код 1, если не прошла хоть одна строка;
  * `answer` — то же, что `system.run`: `check` (по умолчанию — да) и код не 0 — `SysError`;
  * `Docker` — Docker по сокету (вместо `system._UnixHTTP`): 404, 304, 409 и «порт занят» — как у настоящего; `Machine` — сети
    процессов этой машины и её `system.run` (`nsenter -t <pid> …`).
Команда, которой подделка не знает, — отказ теста (`Unknown`), а не «готово»: он не `Exception`, чтобы проход его не проглотил."""
import io
import json
import re
import subprocess
import tarfile
import urllib.parse

from app import system


class Unknown(BaseException):
    """Подделка не знает этой команды: научить её (как отвечает настоящая), а не отвечать «готово»."""


def answer(cmd, rc=0, out="", err="", check=True):
    """Ответ команды — как у system.run: check и код не 0 — SysError."""
    if check and rc:
        raise system.SysError(f"{system.cmd_label(list(cmd))}: {err or out or 'refused'}")
    return subprocess.CompletedProcess(list(cmd), rc, out, err)


class Net:
    """Сеть одного процесса. links — интерфейсы {имя: [адреса «10.8.1.0/24»]}; tables — {"ip awgr": текст, как поставили}; rules —
    {pref: "from … lookup …"}; routes — {"таблица": ["default via … dev …"]}. fail — [(начало команды, код)]: отказать нужной;
    lacks — чего ядро не умеет (кусок строки правил): `nft -f` и `nft -c` отказывают и, как настоящая, печатают саму строку.
    seen — всё, что спрашивали: команда, а у файлов (`nft -f`, `ip -batch`) — и их текст последним словом."""

    def __init__(self, links=None, tables=()):
        self.links = {k: list(v) for k, v in dict(links or {}).items()}
        self.parent, self.units = {}, {}    # на ком интерфейс (macvlan); службы systemd {имя: "active" | "inactive" | …}
        self.index, self.dumps = {}, {}     # номера интерфейсов, если нужны тесту: {имя: номер}; строки `awg show … dump`
        self.ports = {}                     # какой порт слушает интерфейс сервера: {имя: порт}
        self.tables = {t: "" for t in tables}
        self.rules, self.routes, self.fail, self.lacks, self.seen = {}, {}, [], [], []

    def __call__(self, cmd, *, input=None, timeout=30, check=True):
        cmd = [str(c) for c in cmd]
        self.seen.append(list(cmd))
        text = None
        if cmd[0] == "nft" and "-f" in cmd or cmd[:3] == ["ip", "-force", "-batch"]:
            text = input if cmd[-1] == "-" else read(cmd[-1])
            self.seen[-1].append(text or "")
        flat, err = " ".join(cmd), ""
        for start, rc in self.fail:
            if flat.startswith(start) or cmd[-1].endswith(start):
                return answer(cmd, rc, err="refused by the test", check=check)
        if cmd[0] == "nft":
            err = next((ln.strip() for ln in (text or "").split("\n") if any(x in ln for x in self.lacks)), "")
            rc, out = (1, "") if err else self.nft(cmd[1:], text)
        elif cmd[0] == "ip":
            rc, out = self.ip(cmd[1:], text)
        elif cmd[0] in ("awg", "wg") and cmd[1] == "show" and cmd[-1] == "dump" and cmd[2] != "all":
            # строка самого сервера — первой, как у настоящей; подключённых — dumps {интерфейс: строки}
            rc, out = (0, "PRIV\tPUB\t51820\toff\n" + self.dumps.get(cmd[2], "")) if cmd[2] in self.links else (1, "")
        elif cmd[0] in ("awg", "wg") and cmd[1] == "show" and cmd[-1] == "listen-port":
            rc, out = (0, f"{self.ports.get(cmd[2], 0)}\n") if cmd[2] in self.links else (1, "")      # служба ещё запускается — 0
        elif cmd[0] in ("awg", "wg") and cmd[1] == "syncconf":
            rc = int(cmd[2] not in self.links)
            out, err = "", "Unable to retrieve current interface configuration: Protocol not supported" if rc else ""
        elif cmd[:2] == ["systemctl", "is-active"]:
            state = self.units.get(cmd[2], "inactive")
            rc, out = (0 if state == "active" else 3), state + "\n"
        elif cmd[0] == "sysctl":
            rc, out = 0, ""
        elif cmd[-1].endswith("ctflush.py"):
            rc, out = 0, '{"seen": 0, "deleted": 0}\n'      # молчание — «не ответил»: панель спросила бы снова
        else:
            raise Unknown(flat)
        return answer(cmd, rc, out, f"Error: Could not process rule: {err}" if err and cmd[0] == "nft" else err, check=check)

    # ------------------------------------------------------------------ nft
    def nft(self, a, text):
        if "-f" in a:
            new = self.load(text or "")
            if new is None:
                return 1, ""
            if "-c" not in a:
                self.tables = new
            return 0, ""
        what, name = a[:2], " ".join(a[2:4])
        if what == ["list", "tables"]:
            return 0, "".join(f"table {t}\n" for t in self.tables)
        body = self.tables.get(name)
        if body is None:
            return 1, ""                                        # «No such file or directory» — на любой вопрос о том, чего нет
        if what == ["list", "table"]:
            return 0, body
        if what == ["delete", "table"]:
            del self.tables[name]
            return 0, ""
        if len(a) < 5 or what[1] == "element" and a[-1] != "}":
            return 1, ""                                        # syntax error
        if what == ["delete", "element"]:
            m = re.search(rf"(^\tset {re.escape(a[4])} \{{\n)\t\telements = \{{ ([^}}]*) \}}\n", body, re.M)
            have = m.group(2).split(", ") if m else []
            if a[6] not in have:
                return 1, ""
            have.remove(a[6])
            self.tables[name] = body.replace(m.group(0), m.group(1) + (f"\t\telements = {{ {', '.join(have)} }}\n" if have else ""))
            return 0, ""
        if what[0] in ("list", "delete") and what[1] in ("chain", "set", "map"):
            m = re.search(rf"^\t{what[1]} {re.escape(a[4])} \{{\n.*?^\t\}}\n?", body, re.M | re.S)
            if m is None:
                return 1, ""
            if what[0] == "delete":
                self.tables[name] = body.replace(m.group(0), "")
                return 0, ""
            return 0, f"table {name} {{\n{m.group(0)}}}\n"
        raise Unknown("nft " + " ".join(a))

    def load(self, text):
        """`nft -f`: новые таблицы или None — отказ (тогда не меняется ничего)."""
        new, lines, i = dict(self.tables), text.split("\n"), 0
        while i < len(lines):
            m = re.fullmatch(r"(delete table|flush table|table|add table) (\w+ \S+?)( \{)?", lines[i].strip())
            if m and m.group(1) in ("delete table", "flush table"):
                if m.group(2) not in new:
                    return None
                new[m.group(2)] = ""
                if m.group(1) == "delete table":
                    del new[m.group(2)]
            elif (el := re.fullmatch(r"add element (\w+ \S+) (\S+) \{ ([^}]*) \}", lines[i].strip())):
                head = f"\tset {el.group(2)} {{\n"
                if head not in new.get(el.group(1), ""):
                    return None
                new[el.group(1)] = new[el.group(1)].replace(head, f"{head}\t\telements = {{ {el.group(3)} }}\n")
            elif m:
                new.setdefault(m.group(2), "")
                if m.group(3):
                    end = lines.index("}", i)
                    new[m.group(2)] += "\n".join(lines[i + 1:end]) + "\n"
                    i = end
            i += 1
        return new

    # ------------------------------------------------------------------- ip
    def ip(self, a, text):
        if a[:2] == ["-force", "-batch"]:
            if len(a) != 3:
                return 255, ""                                  # «Command line is not complete»: откуда читать, не сказано
            rcs = [self.ip(ln.split(), None)[0] for ln in (text or "").split("\n") if ln.strip()]
            return (1 if any(rcs) else 0), ""                   # -force идёт дальше, но код — об отказе хотя бы одной строки
        js = "-j" in a
        while a and a[0].startswith("-"):
            a = a[1:]
        obj, act, rest = a[0], (a[1] if len(a) > 1 else "show"), a[2:]
        val = {k: v for k, v in zip(rest, rest[1:], strict=False)}
        if obj == "neigh" and act == "flush":
            return 0, ""
        if obj == "addr":
            return self.addr(act, rest, val)
        if obj == "link":
            return self.link(act, rest, js)
        if obj == "rule":
            return self.rule(act, val, js)
        if obj == "route":
            return self.route(act, rest, val, js)
        raise Unknown("ip " + " ".join(a))

    def addr(self, act, rest, val):
        dev = val.get("dev")
        if dev and dev not in self.links:
            return 1, ""
        if act == "show":
            return 0, json.dumps([{"ifname": n, "ifindex": self.index.get(n, i), "addr_info": [
                {"family": "inet", "local": ad.split("/")[0], "prefixlen": int(ad.split("/")[1])} for ad in ads]}
                for i, (n, ads) in enumerate(self.links.items(), 2) if dev in (None, n)])
        have = self.links[dev]
        if act not in ("add", "del"):
            raise Unknown(f"ip addr {act}")
        if (rest[0] in have) == (act == "add"):
            return 2, ""                                        # «File exists» и «Cannot assign requested address»
        (have.append if act == "add" else have.remove)(rest[0])
        return 0, ""

    def link(self, act, rest, js):
        if act == "show":
            name = [x for x in rest if x != "dev"]
            if name and name[0] not in self.links:
                return 1, ""
            names = name[:1] or list(self.links)
            return 0, json.dumps([{"ifname": n} for n in names]) if js else "".join(f"{i}: {n}: <UP>\n" for i, n in enumerate(names, 2))
        if act in ("add", "del"):
            on = rest[1] if rest[0] == "link" else None         # `ip link add link <родитель> name <имя> type macvlan …`
            name = rest[rest.index("name") + 1] if on else rest[0]
            if (name in self.links) == (act == "add") or on and on not in self.links or "type" in rest and rest[rest.index("type") + 1] in self.lacks:
                return (2 if act == "add" else 1), ""
            if act == "add":
                self.links[name] = []
                self.parent[name] = on
            else:
                for x in [x for x, up in self.parent.items() if up == name] + [name]:
                    self.links.pop(x, None)                     # дети уходят вместе с родителем
            return 0, ""
        raise Unknown(f"ip link {act}")

    def rule(self, act, val, js):
        pref = int(val.get("pref") or val.get("priority") or 0)
        if act in ("list", "show"):
            got = {p: t for p, t in sorted(self.rules.items()) if pref in (0, p)}
            return 0, json.dumps([{"priority": p, **as_json(t)} for p, t in got.items()]) if js else \
                "".join(f"{p}:\t{t}\n" for p, t in got.items())
        if act not in ("add", "del"):
            raise Unknown(f"ip rule {act}")
        if (pref in self.rules) == (act == "add"):
            return 2, ""
        if act == "add":
            self.rules[pref] = " ".join(f"{k} {v}" for k, v in val.items() if k in ("from", "to", "iif", "fwmark", "lookup"))
        else:
            del self.rules[pref]
        return 0, ""

    def route(self, act, rest, val, js):
        table = val.get("table", "main")
        have = self.routes.setdefault(table, [])
        if act == "show":
            got = [r for r in have if "via" not in val or f"via {val['via']} " in r + " "]
            return 0, json.dumps([{"dst": r.split()[0]} for r in got]) if js else "".join(r + " \n" for r in got)
        if act == "get":
            way = next((r.split() for r in self.routes["main"] if r.startswith("default ")), None)
            if way is None:
                return 2, ""                                    # «Network is unreachable»
            dev = way[way.index("dev") + 1]
            return 0, json.dumps([{"dst": rest[0], "dev": dev, "prefsrc": (self.links.get(dev) or ["/"])[0].split("/")[0]}])
        if act == "flush":
            if not have:
                return 2, ""                                    # «FIB table does not exist»
            have.clear()
            return 0, ""
        if act not in ("add", "replace", "del"):
            raise Unknown(f"ip route {act}")
        dst = rest[1] if rest[0] == "local" else rest[0]
        old = [r for r in have if r.split()[0] == dst]
        if bool(old) == (act == "add") and act != "replace":
            return 2, ""
        for r in old:
            have.remove(r)
        if act != "del":
            words = rest[:rest.index("table")] if "table" in rest else rest
            have.append(" ".join(words[1:] if rest[0] == "local" else words))
        return 0, ""


def as_json(rule):
    """«from 10.8.1.0/24 iif awg0 lookup 7000» → поля `ip -j rule show`."""
    w = rule.split()
    val = dict(zip(w[::2], w[1::2], strict=False))
    src, _, n = val.get("from", "all").partition("/")
    return {"src": src, **({"srclen": int(n)} if n else {}), "table": val.get("lookup", "main"),
            **({"iif": val["iif"]} if "iif" in val else {}), **({"dst": val["to"].split("/")[0]} if "to" in val else {})}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class Machine:
    """Сети процессов машины и её system.run: {pid: Net}, сеть хоста — pid 1. Команда в сеть процесса, которого нет, — отказ."""

    def __init__(self):
        self.nets = {1: Net({"eth0": ["192.0.2.10/24"]})}

    def run(self, cmd, *, input=None, timeout=30, check=True):
        cmd = [str(c) for c in cmd]
        if cmd[0] != "nsenter":
            return self.nets[1](cmd, input=input, check=check)
        k = cmd.index("--")
        net, rest = self.nets.get(int(cmd[2])), cmd[k + 1:]
        if "-n" not in cmd[:k]:
            net = net and self.nets[1]                          # без -n — в сети самой панели, то есть хоста
        if net is None:
            return answer(cmd, 1, err="No such process", check=check)
        return net(rest, input=input, check=check)


class Docker:
    """Docker по сокету. cs — контейнеры по порядку; у каждого name, id, pid (0 — стоит), policy, ports, mounts, image, files
    {путь: текст}, comes — что сервер в нём делает после запуска: «up» — интерфейс есть, «down» — не поднялся, «falls» — поднялся
    и упал. fail — [(метод, конец пути до «?», код)]: отказать нужному запросу. log — запросы и коды: [(метод, путь, код)].
    networks — сети {имя: тело создания}; у контейнера nets — в каких записан, want — {сеть: заказанный адрес}, ip — {сеть: выданный}. Ответы
    сверены с настоящими 20.10, 24.0, 27.5, 28.5 и 29.10 (2026-12-31): адрес занят — 403, и заказ остаётся записан (до 29-й); отключить
    записанный, но не подключённый работающий контейнер — 500 «is not connected», а подключить такой снова — можно."""

    next_comes = "up"               # что будет с сервером в контейнере, который создадут
    remembers = True                # отказав в подключении, запоминает заказ (Docker до 29)

    def __init__(self, machine=None):
        self.machine, self.cs, self.fail, self.log, self.images, self.pids = machine or Machine(), [], [], [], {}, 100
        self.networks = {}

    def add(self, name, comes="up", running=True, files=None, ports=(), policy="always", mounts=(), iface="awg0"):
        c = {"name": name, "id": f"id-{len(self.log)}-{len(self.cs)}-{name}", "pid": 0, "policy": policy, "ports": list(ports),
             "mounts": list(mounts), "image": "sha256:0", "files": dict(files or {}), "comes": comes, "iface": iface, "status": "created", "nets": ["bridge"],
             "want": {}, "ip": {}}
        self.cs.append(c)
        if running:
            self.start(c)
        return c

    def get(self, key):
        key = urllib.parse.unquote(key)
        return next((c for c in self.cs if key in (c["name"], c["id"])), None)

    def names(self, running=False):
        return [c["name"] for c in self.cs if c["pid"] or not running]

    def start(self, c):
        self.pids += 1
        c.update(pid=self.pids, status="running")
        net = self.machine.nets[c["pid"]] = Net()
        for n in c["nets"]:
            self.join(c, n)
        if c["comes"] != "down":
            net.links[c["iface"]] = ["10.8.1.0/24"]

    def join(self, c, n):
        """Работающий контейнер — в сеть n: адрес и интерфейс (имена eth* — первые свободные)."""
        c["ip"][n] = c["want"].get(n) or "172.17.0.5"
        net = self.machine.nets[c["pid"]]
        name = next(f"eth{i}" for i in range(99) if f"eth{i}" not in net.links)
        net.links[name] = [c["ip"][n] + ("/28" if n in c["want"] else "/16")]

    def taken(self, c, n):
        """Заказанный контейнером адрес в сети n — у другого работающего."""
        return c["want"].get(n) and any(x["ip"].get(n) == c["want"][n] for x in self.cs if x is not c and x["pid"])

    def fall(self):
        """Прошла секунда-другая: сервер, который «поднялся и упал», упал."""
        for c in self.cs:
            if c["comes"] == "falls" and c["pid"]:
                self.machine.nets[c["pid"]].links.pop(c["iface"], None)

    def stop(self, c):
        self.machine.nets.pop(c["pid"], None)
        c.update(pid=0, status="exited", ip={})

    def info(self, c):
        return {"Id": c["id"], "Name": "/" + c["name"], "Image": c["image"], "Mounts": c["mounts"], "Config": {"Image": c["image"]},
                "State": {"Running": bool(c["pid"]), "Pid": c["pid"], "Status": c["status"], "StartedAt": "2026-12-30T01:00:00.5Z",
                          "FinishedAt": "0001-01-01T00:00:00Z" if c["pid"] else "2026-12-30T02:00:00.5Z"},
                "HostConfig": {"RestartPolicy": {"Name": c["policy"]}, "NetworkMode": "bridge",
                               "PortBindings": {f"{p}/udp": [{"HostIp": "", "HostPort": str(p)}] for p in c["ports"]}},
                "NetworkSettings": {"Networks": {n: {"IPAddress": c["ip"].get(n, ""), "IPAMConfig": {"IPv4Address": c["want"][n]} if n in c["want"] else None}
                                                 for n in c["nets"]}}}

    # ------------------------------------------------------------- запросы
    def ask(self, method, url, body=b""):
        path, _, query = url.partition("?")
        q = dict(urllib.parse.parse_qsl(query))
        code, out = next(((rc, {"message": "refused by the test"}) for m, end, rc in self.fail if m == method and path.endswith(end)),
                         None) or self.reply(method, path.strip("/").split("/"), q, body)
        self.log.append((method, url, code))
        return code, out if isinstance(out, bytes) else json.dumps(out).encode() if out is not None else b""

    def reply(self, method, p, q, body):
        if (method, p) == ("GET", ["containers", "json"]):
            only = json.loads(q.get("filters") or "{}").get("network")
            return 200, [{"Id": c["id"], "Names": ["/" + c["name"]]} for c in self.cs if (c["pid"] or q.get("all") == "1")
                         and (only is None or set(only) & set(c["nets"]))]
        if (method, p) == ("GET", ["networks"]):
            return 200, list(self.networks.values())
        if (method, p) == ("POST", ["networks", "create"]):
            b = json.loads(body)
            self.networks[b["Name"]] = b
            return 201, {"Id": "n-" + b["Name"]}
        if p[0] == "networks" and len(p) == 2 and p[1] in self.networks:
            ins = [c for c in self.cs if p[1] in c["ip"]]
            if method == "GET":
                return 200, {**self.networks[p[1]], "Id": "n-" + p[1], "Containers": {c["id"]: {} for c in ins}}
            if ins:
                return 403, {"message": "network has active endpoints"}
            del self.networks[p[1]]
            return 204, None
        if method == "GET" and p[0] == "images" and p[-1] == "json":
            return (200, {"Id": "sha256:0"}) if urllib.parse.unquote("/".join(p[1:-1])) in self.images else (404, {})
        if (method, p) == ("POST", ["commit"]):
            c = self.get(q["container"])
            if c is None:
                return 404, {"message": "No such container"}
            self.images[f"{q['repo']}:{q['tag']}"] = dict(c["files"])       # образ — со всем, что было внутри
            return 201, {"Id": "sha256:1"}
        if method == "DELETE" and p[0] == "images":
            return (200, []) if self.images.pop(urllib.parse.unquote("/".join(p[1:])), None) is not None else (404, {})
        if (method, p) == ("POST", ["containers", "create"]):
            if self.get(q["name"]):
                return 409, {"message": "Conflict. The container name is already in use"}
            b = json.loads(body)
            ports = [int(v[0]["HostPort"]) for v in ((b.get("HostConfig") or {}).get("PortBindings") or {}).values()]
            c = self.add(q["name"], self.next_comes, running=False, ports=ports, files=self.images.get(b.get("Image")))
            c.update(image=b.get("Image"), policy=((b.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "no")
            return 201, {"Id": c["id"]}
        if method == "POST" and p[0] == "networks" and p[2:] in (["connect"], ["disconnect"]):
            c = self.get(json.loads(body)["Container"])
            return (404, {"message": "No such container"}) if c is None else getattr(self, p[2])(c, p[1], json.loads(body))
        c = self.get(p[1]) if p[0] == "containers" and len(p) > 1 else None
        if c is None:
            return 404, {"message": "No such container"}
        return self.one(method, c, p[2] if len(p) > 2 else "", q, body)

    def connect(self, c, n, body):
        if n in c["ip"]:
            return 403, {"message": f"endpoint with name {c['name']} already exists in network {n}"}
        want = ((body.get("EndpointConfig") or {}).get("IPAMConfig") or {}).get("IPv4Address")
        if want and n in self.networks and not self.networks[n]["IPAM"].get("Config"):
            return 400, {"message": "user specified IP address is supported only when connecting to networks with user configured subnets"}
        new = {**c["want"], **({n: want} if want else {})}
        busy = c["pid"] and self.taken({**c, "want": new}, n)
        if not busy or self.remembers:
            c["want"] = new
            c["nets"] = [x for x in c["nets"] if x != n] + [n]
        if busy:
            return 403, {"message": "Address already in use"}
        if c["pid"]:
            self.join(c, n)
        return 200, None

    def disconnect(self, c, n, body):
        if n not in (c["ip"] if c["pid"] else c["nets"]):
            return 500, {"message": f"container {c['id']} is not connected to network {n}"}
        c["nets"].remove(n)
        c["want"].pop(n, None)
        ip = c["ip"].pop(n, None)
        links = self.machine.nets[c["pid"]].links if c["pid"] else {}
        for name in [x for x, ads in links.items() if any(a.split("/")[0] == ip for a in ads)]:
            del links[name]
        return 200, None

    def one(self, method, c, act, q, body):
        if (method, act) == ("GET", "json"):
            return 200, self.info(c)
        if (method, act) == ("DELETE", ""):
            if c["pid"] and q.get("force") != "1":
                return 409, {"message": "container is running"}
            self.stop(c)
            self.cs.remove(c)
            return 204, None
        if (method, act) == ("POST", "update"):
            c["policy"] = json.loads(body)["RestartPolicy"]["Name"]
            return 200, {}
        if (method, act) == ("POST", "rename"):
            if self.get(q["name"]):
                return 409, {"message": "Conflict. The container name is already in use"}
            c["name"] = q["name"]
            return 204, None
        if (method, act) == ("POST", "stop"):
            if not c["pid"]:
                return 304, None
            self.stop(c)
            return 204, None
        if method == "POST" and act in ("start", "restart"):
            if c["pid"] and act == "start":
                return 304, None
            if c["pid"]:
                self.stop(c)
            if any(set(c["ports"]) & set(x["ports"]) for x in self.cs if x is not c and x["pid"]):
                return 500, {"message": "driver failed: port is already allocated"}
            if any(self.taken(c, n) for n in c["nets"]):
                return 500, {"message": "Address already in use"}
            self.start(c)
            return 204, None
        if act == "archive":
            return self.archive(method, c, q["path"], body)
        raise Unknown(f"Docker {method} {act}")

    def archive(self, method, c, path, body):
        if method == "PUT":
            with tarfile.open(fileobj=io.BytesIO(body)) as tf:
                c["files"].update({f"{path}/{m.name}": tf.extractfile(m).read().decode() for m in tf.getmembers() if m.isfile()})
            return 200, None
        got = {k: v for k, v in c["files"].items() if k == path or k.startswith(path.rstrip("/") + "/")}
        if not got:
            return 404, {"message": "Could not find the file"}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            if path not in got:                                 # папка — первой записью архива, как у настоящего
                d = tarfile.TarInfo(path.rstrip("/").split("/")[-1])
                d.type = tarfile.DIRTYPE
                tf.addfile(d)
            for k, v in got.items():
                m = tarfile.TarInfo(k[len(path.rstrip("/").rsplit("/", 1)[0]) + 1:])
                m.size = len(v.encode())
                tf.addfile(m, io.BytesIO(v.encode()))
        return 200, buf.getvalue()

    def conn(self, path, timeout=None):
        """Вместо system._UnixHTTP(сокет, срок)."""
        return Conn(self)


class Conn:
    def __init__(self, docker):
        self.docker = docker

    def request(self, method, path, body=None, headers=None):
        self.status, self.body = self.docker.ask(method, path, body or b"")

    def getresponse(self):
        return self

    def read(self, n=None):
        return self.body

    def close(self):
        pass
