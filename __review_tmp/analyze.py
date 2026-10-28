
# -*- coding: utf-8 -*-
import sys, io, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
from PIL import Image, ImageDraw, ImageFont

SCRATCH = ImageDraw.Draw(Image.new("L",(10,10)))
JP_B="C:/Windows/Fonts/YuGothB.ttc"; JP_M="C:/Windows/Fonts/YuGothM.ttc"
MONO="C:/Windows/Fonts/consola.ttf"; MONO_B="C:/Windows/Fonts/consolab.ttf"
def jp(sz,bold=True): return ImageFont.truetype(JP_B if bold else JP_M, sz)
def mono(sz,bold=False): return ImageFont.truetype(MONO_B if bold else MONO, sz)
FONTS={}
for sz in range(8,120):
    FONTS["yugothb%d"%sz]=jp(sz); FONTS["yugothm%d"%sz]=jp(sz,False)
    FONTS["consolas%d"%sz]=mono(sz); FONTS["consolasb%d"%sz]=mono(sz,True)
def fname(f):
    b=os.path.basename(getattr(f,"path","?")).lower()
    tag="consolas" if "consola" in b else ("yugothb" if "yugothb" in b else "yugothm")
    return "%s%d"%(tag,getattr(f,"size",0))
_c={}
def ink_off(s,f,anchor):
    k=(s,fname(f),anchor)
    if k in _c: return _c[k]
    im=Image.new("L",(3000,400),0); d=ImageDraw.Draw(im)
    d.text((400,170),s,font=f,fill=255,anchor=anchor)
    bb=im.getbbox()
    r=None if not bb else (bb[0]-400,bb[1]-170,bb[2]-400,bb[3]-170)
    _c[k]=r; return r

def run(srcfile, tmpcwd):
    os.makedirs(tmpcwd+"/kataha/knowledge/slides/ja", exist_ok=True)
    src=io.open(srcfile,encoding="utf-8").read().split("\n")
    idx=[i for i,l in enumerate(src) if l.startswith("TOTAL")][0]
    ns={"__name__":"__rec__"}
    exec(compile("\n".join(src[:idx+1]),srcfile,"exec"),ns)
    recs=[]
    def text(d,xy,s,f,fill=None,anchor="la"): recs.append(("text",xy[0],xy[1],s,fname(f),anchor))
    def box(d,x,y,w,h,fill=None,outline=None,r=10,width=2): recs.append(("box",x,y,w,h))
    def chip(d,x,y,label,colour): recs.append(("chip",x,y,label,fname(ns["F_TINY"]),"mm"))
    ns["text"],ns["box"],ns["chip"]=text,box,chip
    old=os.getcwd(); os.chdir(tmpcwd)
    exec(compile("\n".join(src[idx+1:]),srcfile,"exec"),ns)
    os.chdir(old)
    return recs

def rects(recs):
    T=[];B=[]
    for r in recs:
        if r[0]=="text":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an)
            if off: T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=(x+off[0],y+off[1],x+off[2],y+off[3]),
                                 ascent=f.getmetrics()[0]))
        elif r[0]=="chip":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an); cw=SCRATCH.textlength(s,font=f)+24
            T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=(x+off[0],y+off[1],x+off[2],y+off[3]),chip=(x,y,x+cw,y+30),ascent=f.getmetrics()[0]))
        else:
            _,x,y,w,h=r; B.append((x,y,x+w,y+h,w,h))
    return T,B

def rep(name, T, B):
    print("======== %s ========" % name)
    panels=[b for b in B if b[5]>=40 and b[4]>=100]
    # tofu
    for t in T:
        if t["fn"].startswith("consolas"):
            bad=[c for c in t["s"] if ord(c)>127]
            if bad:
                print("  TOFU %s: '%s' -> %d non-ASCII drawn in Consolas: %s" % (t["fn"], t["s"], len(bad), "".join(sorted(set(bad)))))
    # containment
    for t in T:
        ax,ay=t["at"]
        cont=[p for p in panels if p[0]<=ax<=p[2] and p[1]<=ay<=p[3]]
        cont.sort(key=lambda p:(p[2]-p[0])*(p[3]-p[1]))
        if not cont: continue
        p=cont[0]
        i=t["ink"]
        ov_r=i[2]-p[2]; ov_b=i[3]-p[3]; ov_l=p[0]-i[0]; ov_t=p[1]-i[1]
        flags=[n for n,v in [("right",ov_r),("bottom",ov_b),("left",ov_l),("top",ov_t)] if v>0]
        if flags:
            print("  OUTSIDE panel %s: '%s' ink=%s panel=%s overflows %s (r=%d b=%d)" % (p[:4], t["s"], i, p[:4], flags, ov_r, ov_b))
        else:
            near=[]
            if -ov_r<=4: near.append("right %dpx"%(-ov_r))
            if -ov_b<=4: near.append("bottom %dpx"%(-ov_b))
            if len(t["s"])>6 and near:
                print("  NEAR-EDGE '%s' ink=%s panel_right=%d gap_right=%d gap_bottom=%d" % (t["s"], i, p[2], -ov_r, -ov_b))
    # overlaps
    for i in range(len(T)):
        for j in range(i+1,len(T)):
            a,b=T[i],T[j]
            ra=a.get("chip") or a["ink"]; rb=b.get("chip") or b["ink"]
            x0=max(ra[0],rb[0]); y0=max(ra[1],rb[1]); x1=min(ra[2],rb[2]); y1=min(ra[3],rb[3])
            if x1-x0>2 and y1-y0>2:
                print("  OVERLAP %dx%d: '%s'(%s) vs '%s'(%s) zone=(%d,%d,%d,%d)" % (x1-x0,y1-y0,a["s"][:34],a["fn"],b["s"][:34],b["fn"],x0,y0,x1,y1))
    # per-panel whitespace + baseline drift between adjacent lines
    for p in sorted(panels,key=lambda q:(q[1],q[0])):
        inner=[t for t in T if p[0]<=t["at"][0]<=p[2] and p[1]<=t["at"][1]<=p[3] and not t["fn"].startswith("yugothb62")]
        if not inner: 
            print("  EMPTY PANEL %s" % (p[:4],)); continue
        top=min(t["ink"][1] for t in inner); bot=max(t["ink"][3] for t in inner)
        gt=top-p[1]; gb=p[3]-bot
        if abs(gt-gb)>45:
            print("  UNBALANCED panel %s: top pad %d, bottom pad %d (delta %d), panel h=%d" % (p[:4],gt,gb,gb-gt,p[3]-p[1]))
    # baseline drift for stacked same-x lines
    by=[]
    for t in T:
        if t["an"]=="la": by.append(t)
    by.sort(key=lambda t:(t["at"][0]//200, t["at"][1]))
    prev=None
    for t in by:
        if prev and abs(t["at"][0]-prev["at"][0])<40:
            dy=t["at"][1]-prev["at"][1]
            if 0<dy<60 and prev["fn"].split("s")[0]!=t["fn"].split("s")[0]:
                pb=prev["at"][1]+prev["ascent"]; cb=t["at"][1]+t["ascent"]
                print("  BASELINE-SHIFT step %dpx: '%s'(%s) base=%d -> '%s'(%s) base=%d (delta %d)" % (dy,prev["s"][:26],prev["fn"],pb,t["s"][:26],t["fn"],cb,cb-pb))
        prev=t

tmp="E:/int2Dh/kataha/__review_tmp"
for f,name in [("E:/int2Dh/kataha/_jp_base.py","SLIDE 1"),("E:/int2Dh/kataha/_jp23.py","SLIDE 2+3"),("E:/int2Dh/kataha/_jp456.py","SLIDE 4+5+6")]:
    T,B=rects(run(f,tmp))
    rep(name,T,B)
