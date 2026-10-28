
# -*- coding: utf-8 -*-
import sys, io, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
from PIL import Image, ImageDraw, ImageFont

SC = ImageDraw.Draw(Image.new("L",(10,10)))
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
def ink_off(s,f,an):
    k=(s,fname(f),an)
    if k in _c: return _c[k]
    im=Image.new("L",(4000,500),0); d=ImageDraw.Draw(im)
    d.text((600,200),s,font=f,fill=255,anchor=an)
    bb=im.getbbox()
    r=None if not bb else (bb[0]-600,bb[1]-200,bb[2]-600,bb[3]-200)
    _c[k]=r; return r

def run(srcfile, tmpcwd):
    os.makedirs(tmpcwd+"/kataha/knowledge/slides/ja", exist_ok=True)
    L=io.open(srcfile,encoding="utf-8").read().split("\n")
    idx=[i for i,l in enumerate(L) if l.startswith("TOTAL")][0]
    ns={"__name__":"__rec__"}
    exec(compile("\n".join(L[:idx+1]),srcfile,"exec"),ns)
    frames=[]; cur=[0]
    otext,obox,ochip,oslide=ns["text"],ns["box"],ns["chip"],ns["slide"]
    def slide():
        r=oslide(); frames.append([]); cur[0]=len(frames)-1; return r
    def text(d,xy,s,f,fill=None,anchor="la"):
        frames[cur[0]].append(("text",xy[0],xy[1],s,fname(f),anchor))
    def box(d,x,y,w,h,fill=None,outline=None,r=10,width=2):
        frames[cur[0]].append(("box",x,y,w,h))
    def chip(d,x,y,label,colour):
        frames[cur[0]].append(("chip",x,y,label,fname(ns["F_TINY"]),"mm"))
    ns.update(text=text,box=box,chip=chip,slide=slide)
    old=os.getcwd(); os.chdir(tmpcwd); exec(compile("\n".join(L[idx+1:]),srcfile,"exec"),ns); os.chdir(old)
    return frames

def build(fr):
    T=[];P=[]
    for r in fr:
        if r[0]=="text":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an)
            T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=(x+off[0],y+off[1],x+off[2],y+off[3]),asc=f.getmetrics()[0],w=SC.textlength(s,font=f)))
        elif r[0]=="chip":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an); cw=SC.textlength(s,font=f)+24
            T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=(x+off[0],y+off[1],x+off[2],y+off[3]),asc=f.getmetrics()[0],w=cw,chip=(x,y,x+cw,y+30)))
        else:
            _,x,y,w,h=r; P.append((x,y,x+w,y+h,w,h))
    return T,P

tmp="E:/int2Dh/kataha/__review_tmp"
allf=[]
for f in ["E:/int2Dh/kataha/_jp_base.py","E:/int2Dh/kataha/_jp23.py","E:/int2Dh/kataha/_jp456.py"]:
    allf += run(f,tmp)

for n,fr in enumerate(allf,1):
    T,P=build(fr)
    panels=[p for p in P if p[4]>=100 and p[5]>=60]
    print("================ SLIDE %d ================" % n)
    # tofu
    for t in T:
        if t["fn"].startswith("consolas"):
            bad=[c for c in t["s"] if ord(c)>0x2000 or (0x3000<=ord(c)<=0x9fff)]
            if bad: print(" TOFU[%s] %r  (%d chars)" % (t["fn"], t["s"][:60], len(bad)))
    # outside / near edge
    for t in T:
        ax,ay=t["at"]; c=[p for p in panels if p[0]<=ax<=p[2] and p[1]<=ay<=p[3]]
        c.sort(key=lambda p:p[4]*p[5])
        if not c: continue
        p=c[0]; i=t["ink"]
        gr=p[2]-i[2]; gb=p[3]-i[3]; gl=i[0]-p[0]; gt=i[1]-p[1]
        if gr<0 or gb<0 or gl<0 or gt<0:
            print(" PAST-EDGE p%s %r ink=%s gaps L%d T%d R%d B%d" % (p[:4], t["s"][:44], i, gl,gt,gr,gb))
    # text-text overlap
    for i in range(len(T)):
        for j in range(i+1,len(T)):
            a,b=T[i],T[j]; ra=a.get("chip") or a["ink"]; rb=b.get("chip") or b["ink"]
            x0=max(ra[0],rb[0]); y0=max(ra[1],rb[1]); x1=min(ra[2],rb[2]); y1=min(ra[3],rb[3])
            if x1-x0>3 and y1-y0>1:
                print(" COLLIDE %dx%d %r vs %r @(%d,%d)" % (x1-x0,y1-y0,a["s"][:40],b["s"][:40],x0,y0))
    # panel padding
    for p in sorted(panels,key=lambda q:(q[1],q[0])):
        inner=[t for t in T if p[0]<=t["at"][0]<=p[2] and p[1]<=t["at"][1]<=p[3]]
        if not inner: continue
        top=min(t["ink"][1] for t in inner); bot=max(t["ink"][3] for t in inner)
        gt=top-p[1]; gb=p[3]-bot
        if abs(gt-gb)>=30: print(" PAD p%s  h=%d top=%d bottom=%d delta=%d" % (p[:4],p[5],gt,gb,gb-gt))
    # baseline stack
    for t in T:
        pass
    print()
