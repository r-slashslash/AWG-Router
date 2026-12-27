"""Лист снимков: sheet.py <out.png> <ширина колонки> файл файл …"""
import sys
from PIL import Image, ImageDraw
out,w=sys.argv[1],int(sys.argv[2]); fs=sys.argv[3:]
H=int(__import__('os').environ.get('MAXH','2400'))
ims=[]
for f in fs:
    im=Image.open(f).convert('RGB'); 
    if im.width!=w: im=im.resize((w,int(im.height*w/im.width)),Image.LANCZOS)
    ims.append((f.split('/')[-1],im.crop((0,0,w,min(im.height,H)))))
W=(w+10)*len(ims); hh=max(i.height for _,i in ims)+18
s=Image.new('RGB',(W,hh),'#888'); d=ImageDraw.Draw(s); x=0
for n,i in ims: s.paste(i,(x,18)); d.text((x+3,3),n[:40],fill='#fff'); x+=w+10
s.save(out); print(s.size)
