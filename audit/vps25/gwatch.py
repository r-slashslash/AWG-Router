"""Проверка Ч, часть 2а4 (2а.18): ворота порта (`inet awgr_gate`, набор ports) раз в 0,1 с с первых секунд загрузки — строка
при каждой смене: «<время> gates=[<порт>[:<срок>],…]» (без срока — ворота «навсегда»; «none» — таблицы или набора нет).
Читает nft (таблица маленькая, своя), не трогает правила. Запускает boot.sh, если есть $P/gw-on.
    python3 gwatch.py <секунд>"""
import re
import subprocess
import sys
import time

end = time.time() + float(sys.argv[1] if len(sys.argv) > 1 else 7200)
last = None
while time.time() < end:
    try:
        p = subprocess.run(["nft", "list", "set", "inet", "awgr_gate", "ports"], capture_output=True, text=True, timeout=5)
        if p.returncode != 0:
            cur = "none"
        else:
            m = re.search(r"elements\s*=\s*\{([^}]*)\}", p.stdout, re.S)
            els = []
            for e in (m.group(1).split(",") if m else []):
                w = e.split()
                if not w:
                    continue
                if "timeout" in w or "expires" in w:
                    exp = w[w.index("expires") + 1] if "expires" in w else "?"
                    els.append(f"{w[0]}:{exp}")
                else:
                    els.append(f"{w[0]}:forever")
            cur = ",".join(sorted(els)) or "empty"
    except (OSError, subprocess.TimeoutExpired) as e:
        cur = f"err:{type(e).__name__}"
    # срок «expires» меняется каждый раз — строка только при смене состава и вида (навсегда / со сроком)
    key = re.sub(r":(?!forever)[^,]*", ":t", cur)
    if key != last:
        print(f"{time.time():.3f} gates=[{cur}]", flush=True)
        last = key
    time.sleep(0.1)
