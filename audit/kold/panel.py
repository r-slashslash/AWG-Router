"""Что сказала бы панель по журналу установки: состояние, why, cmd и строки журнала для браузера (настоящий app/kernelmod.py)."""
import json
import os
import shutil
import sys
import tempfile
import time

d = tempfile.mkdtemp()
os.environ.update(DATA_DIR=d, DRY_RUN="1", PANEL_PASSWORD="x")
sys.path.insert(0, "/root/src")
shutil.copy(sys.argv[1], os.path.join(d, "kernel.log"))
from app import kernelmod  # noqa: E402

kernelmod.update(job={"started": time.time()})
st = kernelmod.status()
lines = kernelmod.log_lines()
print("PANEL " + json.dumps({k: st.get(k) for k in ("state", "exit", "why", "cmd")}))
print("PANEL service lines hidden: " + ("yes" if not [x for x in lines if x.strip().startswith(("why=", "exit="))] else "NO"))
