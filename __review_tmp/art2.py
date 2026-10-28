
# -*- coding: utf-8 -*-
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
from PIL import Image
D="E:/int2Dh/kataha/kataha/knowledge/slides/ja/"
def art(p,x0,y0,x1,y1,thr=90):
    im=Image.open(p).convert("RGB")
    print("\n== %s (%d,%d)-(%d,%d)" % (p.split('/')[-1],x0,y0,x1,y1))
    for y in range(y0,y1):
        row=""
        for x in range(x0,x1):
            r,g,b=im.getpixel((x,y)); lum=(r*299+g*587+b*114)//1000
            row+=" " if lum<thr else "#"
        if row.strip(): print("%4d|%s|"%(y,row))
# slide 3 row7 sub kana zone: string at x=200 y=892 consolas17, kana at ~x 546..574
art(D+"03-chain.png", 520, 884, 610, 910)
# slide 4 CSP: 'は' at x~232 y 951
art(D+"04-sink.png", 190, 946, 320, 972)
# slide 2 col3 isValidURL kana zone x 1290..1560 y 448..474 (already seen) -> instead slide2 panel3 'そのまま current にする' check Latin in YuGothM19
art(D+"02-defects.png", 1295, 424, 1470, 450)
