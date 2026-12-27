"""Лист окон 1280: вырезает окно (640 по центру) и ставит рядом. dsheet.py out.png lang имя имя …"""
import sys
from PIL import Image, ImageDraw
out,lang=sys.argv[1:3]; ims=[]
D=__import__('os').environ.get('D','f1280')
for n in sys.argv[3:]:
    im=Image.open(f'{D}/{n}-{lang}-1280.png').convert('RGB'); im=im.crop((316,0,964,im.height)); 
    px=im.load(); t=0; b=im.height
    base=px[2,2]
    col=[im.getpixel((330,y)) for y in range(im.height)]
    white=[y for y,c in enumerate(col) if min(c)>240 or max(c)<60]
    if white: t,b=max(0,white[0]-4),min(im.height,white[-1]+6)
    ims.append((n,im.crop((0,t,648,b))))
W=658*len(ims); h=max(i.height for _,i in ims)+18
s=Image.new('RGB',(W,h),'#777'); d=ImageDraw.Draw(s); x=0
for n,i in ims: s.paste(i,(x,18)); d.text((x+3,3),n,fill='#fff'); x+=658
s.save(out); print(s.size)
