import sys, os, tempfile; sys.path.insert(0, sys.argv[1]); os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x")
from app import domains
D = "/home/claude/ext/dlc/data/"
print(sys.argv[1], len(domains.parse(open(D + "category-ip-geo-detect").read())))
