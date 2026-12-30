"""Файлы «до панели» и наборы в силе режима хоста — случайные настройки: <папка>/hold-N.nft, live-N.nft. python3 nftgen.py <код> <папка> <сколько> [зерно]"""
import os, random, re, sys
CODE, OUT, K = sys.argv[1], sys.argv[2], int(sys.argv[3])
HERE = os.path.dirname(os.path.abspath(__file__))
seed = sys.argv[4] if len(sys.argv) > 4 else "5"
sys.argv = ["x", CODE, "host", "0", seed]
src = open(f"{HERE}/holdstale.py", encoding="utf-8").read().replace('"..", "..", "1а", "stands", "model.py"', '"model.py"')
exec(compile(src, "holdstale.py", "exec"))
os.makedirs(OUT, exist_ok=True)
big = [f"{random.Random(i).randint(11, 200)}.{i % 256}.{(i // 256) % 256}.0/24" for i in range(12302)]
from app.engine import server as S
for i in range(K):
    x = rand_state()
    st, health, used, rused, lists = x
    st["settings"].update(panel_dns=i % 2 == 0)
    if i % 10 == 0: lists[next(iter(lists))] = big           # список России
    for mode in ("hold", "live"):
        e = eng(*x); e._balance(st)
        tgt.wg_net = NETS["wg"] if i % 3 else None
        port = 10443 if e.domain_rules_on(st) else None
        text = e.hold_ruleset(tgt, st) if mode == "hold" else e.build_ruleset(tgt, st, port, quic=bool(port) and i % 2 == 0)
        open(f"{OUT}/{mode}-{i:03}.nft", "w").write(text)
open(f"{OUT}/hold6.nft", "w").write(S.v6_ruleset(["awg0", "awgw0"]))
print("files", len(os.listdir(OUT)), "sets in live 0:", re.findall(r"set \w+ {", open(f"{OUT}/live-001.nft").read())[:4])
