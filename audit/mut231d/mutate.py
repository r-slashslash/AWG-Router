"""Сетевые поломки части 1г этапа 2.3 (временный стенд): одна замена строки по имени — в этом же дереве."""
import sys

M = {
    "no-recreate": ("app/system.py", "(last is not None and last.port in bound or len(bound) == 1):",
                    "(last is not None and last.port in bound or len(bound) == 1) and False:"),
    "stop304": ("app/system.py", 'if "HTTP 304" not in str(e):\n            raise', "raise"),
    "recreate-back-new": ("app/system.py", "prev = cur.with_interface(last) if pending else awgserver.parse(cur.render())",
                          "prev = awgserver.parse(cur.render())"),
    "old-gate-stays": ("app/system.py", "                gate_open(ports=[old_port], always=True)", "                pass"),
    "discover-env-hand": ("app/system.py", "                if awg_hand_stopped() == name:", "                if False:"),
    "hand-silent": ("app/engine/server.py", '                self.event("error", Msg("ev.awg_hand_stopped"))',
                    "                pass"),
    "host-no-ufw": ("app/system.py", "            open_firewall_udp(t, cur.port)      # только после", "            pass  # только после"),
    "host-refusal-raises": ("app/system.py",
                            "    except (SysError, OSError, subprocess.SubprocessError) as e:\n        # awg-quick up",
                            "    except ZeroDivisionError as e:\n        # awg-quick up"),
    "listen-port-ignored": ("app/system.py", "        return not got.isdigit() or int(got) == want", "        return True"),
    "no-pending-host": ("app/system.py", "    if cur is None or last is None or cur.same_interface(last):",
                        "    if True:"),
}

name = sys.argv[1]
path, old, new = M[name]
with open(path, encoding="utf-8") as f:
    s = f.read()
assert s.count(old) == 1, (name, s.count(old))
with open(path, "w", encoding="utf-8") as f:
    f.write(s.replace(old, new))
print("breakage:", name)
