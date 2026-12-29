"""Host mode ruleset with a speed limit shared by a SOCKS5 exit and another one: what the system's own nft of old distributions does with it."""
import os,re,sys,tempfile
sys.path.insert(0,os.getcwd()); os.environ.setdefault("DATA_DIR",tempfile.mkdtemp())
from app import nftgen
sox={"num":1,"snat":"","mtu":8500,"sox":{"port":10500,"lims":{2:10501}}}; awg={"num":3,"snat":"10.9.0.2","mtu":1280}
def gen(shared): return nftgen.generate(["awg0"],{"a":["1.1.1.0/24"]},[sox,awg],{"rules":[],"default":1},{},labels=True,limits={2:(1000,2000)},host_nft=True,shared=shared)
d=sys.argv[1]; os.makedirs(d,exist_ok=True)
a,b=gen(set()),gen({2}); c=re.sub(r"(set rc_\d+ \{\n\t\t)type ipv4_addr",r"\1typeof ip saddr",b)
assert "rc_2" not in a and "type ipv4_addr" in b and "type ipv4_addr" not in c.split("rc_2",1)[1][:60]
for n,t in (("plain",a),("shared",b),("fixed",c)): open(f"{d}/{n}.nft","w").write(t)
hold=nftgen.generate(["awg0"],{"a":["1.1.1.0/24"]},[sox,awg],{"rules":[],"default":1},{},host_nft=True,hold=True)
open(f"{d}/hold.nft","w").write(hold)
