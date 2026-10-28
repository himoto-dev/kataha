
# -*- coding: utf-8 -*-
import sys, io, os, json, re
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
from PIL import Image, ImageDraw, ImageFont

SRC = {"s1":"E:/int2Dh/kataha/_jp_base.py","s23":"E:/int2Dh/kataha/_jp23.py","s456":"E:/int2Dh/kataha/_jp456.py"}
os.chdir("E:/int2Dh/kataha/__review_tmp" if os.path.isdir("E:/int2Dh/kataha/__review_tmp") else ".")
os.makedirs("kataha/knowledge/slides/ja", exist_ok=True)

_scratch = ImageDraw.Draw(Image.new("L",(10,10)))

def ink_off(s, f, anchor):
    im = Image.new("L",(2600,300),0); d=ImageDraw.Draw(im)
    d.text((300,120), s, font=f, fill=255, anchor=anchor)
    bb = im.getbbox()
    if not bb: return None
    return (bb[0]-300, bb[1]-120, bb[2]-300, bb[3]-120)

def fname(f):
    p = getattr(f,"path","?")
    base = os.path.basename(p).lower()
    tag = "consolas" if "consola" in base else ("yugothb" if "yugothb" in base else ("yugothm" if "yugothm" in base else base))
    return "%s%d" % (tag, getattr(f,"size",0))

def run(srcfile, header_end_marker, body_start_marker, tag):
    src = io.open(srcfile, encoding="utf-8").read()
    lines = src.split("\n")
    # find split: last header line is TOTAL = 6
    idx = None
    for i,l in enumerate(lines):
        if l.startswith("TOTAL"):
            idx = i; break
    header = "\n".join(lines[:idx+1])
    body = "\n".join(lines[idx+1:])
    ns = {"__name__":"__rec__"}
    exec(compile(header, srcfile, "exec"), ns)
    recs = []
    otext, obox, ochip = ns["text"], ns["box"], ns["chip"]
    def text(d, xy, s, f, fill=None, anchor="la"):
        recs.append(("text", xy[0], xy[1], s, fname(f), anchor))
        return None
    def box(d, x, y, w, h, fill=None, outline=None, r=10, width=2):
        recs.append(("box", x, y, w, h, "%s" % (tuple(outline) if isinstance(outline,tuple) else outline)))
        return None
    def chip(d, x, y, label, colour):
        recs.append(("chip", x, y, label, fname(ns["F_TINY"]), "mm"))
        return 0
    ns["text"], ns["box"], ns["chip"] = text, box, chip
    prefix = "kataha/knowledge/slides/ja/"
    exec(compile(body, srcfile, "exec"), ns)
    return recs

def analyze(recs, label):
    out = []
    texts=[]; boxes=[]
    for r in recs:
        if r[0]=="text":
            _,x,y,s,fn,anchor = r
            f = None
            # resolve font object by matching metrics: use ns fonts rebuilt
            f = FONTS.get(fn)
            off = ink_off(s, f, anchor) if f else None
            if off: texts.append(dict(kind="text", s=s, fn=fn, anchor=anchor, ink=(x+off[0], y+off[1], x+off[2], y+off[3]), at=(x,y)))
        elif r[0]=="box":
            _,x,y,w,h,col = r
            boxes.append(dict(kind="box", rect=(x,y,x+w,y+h), w=w, h=h, color=col))
        elif r[0]=="chip":
            _,x,y,s,fn,anchor = r
            f = FONTS.get(fn); off = ink_off(s,f,anchor)
            chipw = _scratch.textlength(s, font=f)+24
            if off: texts.append(dict(kind="chip", s=s, fn=fn, anchor=anchor, ink=(x+off[0], y+off[1], x+off[2], y+off[3]), at=(x,y), chipbox=(x, y, x+chipw, y+30)))
    return texts, boxes

# build font table identical to scripts
JP_B="C:/Windows/Fonts/YuGothB.ttc"; JP_M="C:/Windows/Fonts/YuGothM.ttc"
MONO="C:/Windows/Fonts/consola.ttf"; MONO_B="C:/Windows/Fonts/consolab.ttf"
def jp(sz,bold=True): return ImageFont.truetype(JP_B if bold else JP_M, sz)
def mono(sz,bold=False): return ImageFont.truetype(MONO_B if bold else MONO, sz)
FONTS = {}
for sz in [62,40,34,28,24,22,21,20,19,18,17,16,15,12,10,9,8]:
    for nm,f in [("yugothb%d"%sz, jp(sz)), ("yugothm%d"%sz, jp(sz,False))]:
        pass
# explicit
for sz in range(8,100):
    FONTS["yugothb%d"%sz]=jp(sz); FONTS["yugothm%d"%sz]=jp(sz,False)
    FONTS["consolas%d"%sz]=mono(sz); FONTS["consolasb%d"%sz]=mono(sz,True)
print("fonts ready", len(FONTS))
