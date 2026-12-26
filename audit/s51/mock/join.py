import sys
from PIL import Image
out,cols,*fs=sys.argv[1:]; cols=int(cols); ims=[Image.open(f'{f}.png').convert('RGB') for f in fs]
rows=[ims[i:i+cols] for i in range(0,len(ims),cols)]; W=max(sum(i.width for i in r)+20*(len(r)-1) for r in rows); H=sum(max(i.height for i in r) for r in rows)+20*(len(rows)-1)
o=Image.new('RGB',(W,H),(120,120,120)); y=0
for r in rows:
    x=0
    for i in r: o.paste(i,(x,y)); x+=i.width+20
    y+=max(i.height for i in r)+20
o.save(out)
