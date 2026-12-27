import sys
from PIL import Image
out, W, *fs = sys.argv[1:]; W = int(W); ims = []
for f in fs:
    i = Image.open(f"page3/shots/{f}.png").convert("RGB"); k = min(1, W / i.width); ims.append(i.resize((int(i.width * k), int(i.height * k))))
H = max(i.height for i in ims); s = Image.new("RGB", (sum(i.width + 14 for i in ims), H), (120, 120, 120)); x = 0
for i in ims: s.paste(i, (x, 0)); x += i.width + 14
s.save(out)
