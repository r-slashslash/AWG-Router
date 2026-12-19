"""Программа выходов для стенда: NEWOPT — «alone» (соседей по памяти нет: сайт и клиент стенда — на этой же машине), имя=число — константы."""
import os, sys
sys.path.insert(0, os.environ["CODE"])
from app import socksout, tcpmem
for o in os.environ.get("NEWOPT", "").split(","):
    if o == "alone":
        tcpmem.Ceiling.__init__.__defaults__ = (None, lambda: None, *tcpmem.Ceiling.__init__.__defaults__[2:])
    elif "=" in o:
        k, v = o.split("=")
        m = tcpmem if hasattr(tcpmem, k) else socksout
        setattr(m, k, type(getattr(m, k))(float(v)))
sys.exit(socksout.main())
