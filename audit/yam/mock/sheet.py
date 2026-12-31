"""sheet.py out.png w file… — склейка снимков для просмотра"""
import sys
from PIL import Image
out, H = sys.argv[1], int(sys.argv[2]); ims = [Image.open(f).convert("RGB") for f in sys.argv[3:]]
ims = [i.resize((max(1, int(i.width * H / i.height)), H)) if i.height > H else i for i in ims]
W = sum(i.width for i in ims) + 20 * (len(ims) + 1); s = Image.new("RGB", (W, max(i.height for i in ims) + 40), (200, 60, 120)); x = 20
for i in ims: s.paste(i, (x, 20)); x += i.width + 20
s.save(out)
