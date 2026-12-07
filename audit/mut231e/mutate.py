"""Сетевые поломки части 1д этапа 2.3 (временный стенд): одна замена строки по имени — в этом же дереве."""
import sys

M = {
    "ignore-wg": ("app/api/backup.py", 'if body.get("server_wg") and b.get("server_wg") is not None else None',
                  "if False else None"),
    "guard-kept": ("app/wginput.py", "            os.unlink(_panel(hd, g.format(iface=config.WG_IFACE)))\n        except FileNotFoundError:\n            pass\n\n\ndef pick_port",
                   "            pass\n        except FileNotFoundError:\n            pass\n\n\ndef pick_port"),
    "no-recreate": ("app/api/backup.py", "            wginput.recreate()          # проход", "            pass          # проход"),
    "host-no-restart": ("app/api/backup.py", "                    live.restart()", "                    pass"),
    "host-nat-kept": ("app/api/backup.py",
                      '                live.native(["sh", "-c", awgserver.drop_nat_cmd(old_net)], check=False, timeout=30)',
                      "                pass"),
    "host-no-ufw": ("app/api/backup.py", "                system.open_firewall_udp(live, sc.port)", "                pass"),
}

name = sys.argv[1]
path, old, new = M[name]
with open(path, encoding="utf-8") as f:
    s = f.read()
assert s.count(old) == 1, (name, s.count(old))
with open(path, "w", encoding="utf-8") as f:
    f.write(s.replace(old, new))
print("breakage:", name)
