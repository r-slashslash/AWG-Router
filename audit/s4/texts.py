"""ВРЕМЕННО: таблица своих портов во всех видах и ворота — для старых nft."""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from app import inaddr as i  # noqa: E402
E = i.Entry
print(i.table([E("awg", "198.51.100.20", 443, 47823), E("wg", "*", 8443, 6184), E("awg", "198.51.100.10", 4443, 47823), E("awg", "203.0.113.9", 53, 47823, "172.17.0.2"),
               E("go", "!198.51.100.10", 47823, 47823), E("exit", "!198.51.100.10", 51999, 51999)], "eth0", "198.51.100.10", ("awg0", "awgw0"), {(51999, "198.51.100.20")}))
print("table inet awgr_gate\ndelete table inet awgr_gate\ntable inet awgr_gate {\n\tchain p47823 {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\t"
      + i._match(E("awg", "198.51.100.20", 443, 47823)) + " drop\n\t}\n}")
