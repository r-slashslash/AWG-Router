"""Поломки защит выключателя AmneziaWG (этап 2.3, часть 1б) для сетевых проверок: python3 mutate.py <имя>."""
import sys

MUTS = {
    "no-stop": [("app/system.py", "    if state.get(\"Running\"):\n        docker_api(\"POST\", f\"/containers/{q}/stop?t=3\", timeout=40)",
                 "    if False:\n        docker_api(\"POST\", f\"/containers/{q}/stop?t=3\", timeout=40)")],
    "hand-open": [("app/system.py", "        net = None if awg_is_off(t) else t.client_net()\n    except Exception:  # noqa: BLE001\n        net = None\n    if net:\n        out.append((net, t.link[\"awg\"]))",
                   "        net = t.client_net()\n    except Exception:  # noqa: BLE001\n        net = None\n    if net:\n        out.append((net, t.link[\"awg\"]))"),
                  ("app/system.py", "    if rec.get(\"own\"):\n        d = routernet.input_dir(name)", "    if False:\n        d = routernet.input_dir(name)"),
                  ("app/system.py", "    if ports and not gate_has(ports):\n        gate_close(ports, forever=True)", "    if False:\n        gate_close(ports, forever=True)")],
    "route-stays": [("app/engine/server.py", "off = [lay[\"awg\"]] if system.awg_is_off(t) else []", "off = []")],
    "host-open": [("app/system.py", "names = [] if host and awg_is_off(t) else [t.iface]", "names = [t.iface]"),
                  ("app/system.py", "out = [t.iface] if awg_is_off(t) else []", "out = []")],
    "host-no-listen": [("app/engine/sni.py", "            if system.awg_is_off(t) else [t.iface]", "            if False else [t.iface]")],
}

for f, old, new in MUTS[sys.argv[1]]:
    s = open(f).read()
    assert s.count(old) == 1, (f, old[:60], s.count(old))
    open(f, "w").write(s.replace(old, new))
    print(f"mutated {f}: {old.strip()[:60]!r}")
