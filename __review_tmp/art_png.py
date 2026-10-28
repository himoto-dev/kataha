
# -*- coding: utf-8 -*-
import sys, io, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
from PIL import Image

def art(path, x0,y0,x1,y1, thr=100, step=1):
    im = Image.open(path).convert("RGB")
    print("\n-- %s  (%d,%d)-(%d,%d) --" % (os.path.basename(path), x0,y0,x1,y1))
    for y in range(y0,y1,step):
        row=""
        for x in range(x0,x1,step):
            r,g,b=im.getpixel((x,y))
            lum=(r*299+g*587+b*114)//1000
            row += " " if lum<thr else ("#" if (r>g+40 and r>b+40) else ("*" if g>r and g>b else ("B" if b>g+30 else "+")))
        if row.strip(): print("%4d %s" % (y,row))

D="E:/int2Dh/kataha/kataha/knowledge/slides/ja/"
# slide 1: box2 mono(15) line 同じベクタ、スコープのみ変更 at (690,656)
art(D+"01-title.png", 682, 648, 900, 676)
# slide 2 col1 will-redirect line at (140,456)
art(D+"02-defects.png", 132, 448, 360, 474, step=1)
# slide 2 col3 isValidURL line at (1300,456)
art(D+"02-defects.png", 1290, 448, 1560, 474)
# slide 3 link7 sub => row7: y = 180+6*108=828; sub at y+64=892, line at (200,892)
art(D+"03-chain.png", 192, 884, 440, 910)
# slide 4 bottom CSP line at (110,950)
art(D+"04-sink.png", 102, 942, 900, 968)
# slide 2 col1 will-navigate line at (140,392)
art(D+"02-defects.png", 132, 384, 420, 410)
