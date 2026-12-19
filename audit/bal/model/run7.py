import sys
sys.path[:0] = ["/home/claude/work/model"]
from run4 import one, SETS, G
for cs in ("тесно 60/120/250", "просторно 100/300/1000"):
    for it in (0.3, 1.0):
        o = t = 0
        for sd in range(12):
            _, m = one(("1. Сутки", "новая, ширина указана", cs, sd, it)); o += m.get("one", 0); t += m.get("sat", 0)
        print(cs, it, f"забит, а без одной закачки не был бы: {100*o/max(t,1):.0f}%")
