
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
def run(srcfile,tmpcwd):
    os.makedirs(tmpcwd+"/kataha/knowledge/slides/ja",exist_ok=True)
    L=io.open(srcfile,encoding="utf-8").read().split("\n")
    idx=[i for i,l in enumerate(L) if l.startswith("TOTAL")][0]
    ns={"__name__":"__rec__"}
    exec(compile("\n".join(L[:idx+1]),srcfile,"exec"),ns)
    frames=[];cur=[0]
    oslide=ns["slide"]
    def slide():
        r=oslide(); frames.append([]); cur[0]=len(frames)-1; return r
    def text(d,xy,s,f,fill=None,anchor="la"): frames[cur[0]].append(("text",xy[0],xy[1],s,fname(f),anchor))
    def box(d,x,y,w,h,fill=None,outline=None,r=10,width=2): frames[cur[0]].append(("box",x,y,w,h))
    def chip(d,x,y,label,colour): frames[cur[0]].append(("chip",x,y,label,fname(ns["F_TINY"]),"mm"))
    ns.update(text=text,box=box,chip=chip,slide=slide)
    old=os.getcwd(); os.chdir(tmpcwd); exec(compile("\n".join(L[idx+1:]),srcfile,"exec"),ns); os.chdir(old)
    return frames
def build(fr):
    T=[];P=[]
    for r in fr:
        if r[0]=="text":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an)
            ink=None if not off else (x+off[0],y+off[1],x+off[2],y+off[3])
            T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=ink,asc=f.getmetrics()[0],w=SC.textlength(s,font=f)))
        elif r[0]=="chip":
            _,x,y,s,fn,an=r; f=FONTS[fn]; off=ink_off(s,f,an); cw=SC.textlength(s,font=f)+24
            T.append(dict(s=s,fn=fn,an=an,at=(x,y),ink=(x+off[0],y+off[1],x+off[2],y+off[3]),asc=f.getmetrics()[0],w=cw,chip=(x,y,x+cw,y+30)))
        else:
            _,x,y,w,h=r; P.append((x,y,x+w,y+h,w,h))
    return T,P
tmp="E:/int2Dh/kataha/__review_tmp"
allf=[]
for f in ["E:/int2Dh/kataha/_jp_base.py","E:/int2Dh/kataha/_jp23.py","E:/int2Dh/kataha/_jp456.py"]:
    allf+=run(f,tmp)
for n,fr in enumerate(allf,1):
    T,P=build(fr); T=[t for t in T if t["ink"]]
    panels=[p for p in P if p[4]>=100 and p[5]>=60]
    print("=========== SLIDE %d ===========" % n)
    for t in T:
        ax,ay=t["at"]; c=[p for p in panels if p[0]<=ax<=p[2] and p[1]<=ay<=p[3]]
        c.sort(key=lambda p:p[4]*p[5])
        if not c: 
            i=t["ink"]; print(" NO-PANEL %r ink=%s" % (t["s"][:40], i)); continue
        p=c[0]; i=t["ink"]
        gl=i[0]-p[0]; gt=i[1]-p[1]; gr=p[2]-i[2]; gb=p[3]-i[3]
        if min(gl,gt,gr,gb)<12:
            print(" TIGHT p%s %r gaps L%d T%d R%d B%d" % (p[:4],t["s"][:42],gl,gt,gr,gb))
    for i in range(len(T)):
        for j in range(i+1,len(T)):
            a,b=T[i],T[j]; ra=a.get("chip") or a["ink"]; rb=b.get("chip") or b["ink"]
            x0=max(ra[0],rb[0]);y0=max(ra[1],rb[1]);x1=min(ra[2],rb[2]);y1=min(ra[3],rb[3])
            if x1-x0>3 and y1-y0>1: print(" COLLIDE %dx%d %r|%s vs %r|%s" % (x1-x0,y1-y0,a["s"][:36],a["fn"],b["s"][:36],b["fn"]))
    for p in sorted(panels,key=lambda q:(q[1],q[0])):
        inner=[t for t in T if p[0]<=t["at"][0]<=p[2] and p[1]<=t["at"][1]<=p[3]]
        if not inner: print(" EMPTY p%s" % (p[:4],)); continue
        top=min(t["ink"][1] for t in inner); bot=max(t["ink"][3] for t in inner)
        if abs((top-p[1])-(p[3]-bot))>=25: print(" PAD p%s h=%d top=%d bottom=%d" % (p[:4],p[5],top-p[1],p[3]-bot))
    # stacked same-x monotone: report baseline deltas where font family changes
    st={}
    for t in T:
        if t["an"]!="la": continue
        st.setdefault(t["at"][0],[]).append(t)
    for x,lst in st.items():
        lst.sort(key=lambda t:t["at"][1])
        for a,b in zip(lst,lst[1:]):
            if b["at"][1]-a["at"][1]>60: continue
            ba=a["at"][1]+a["asc"]; bb=b["at"][1]+b["asc"]
            fam=lambda t: t["fn"].rstrip("0123456789")
            if fam(a)!=fam(b):
                print(" BASELINE x=%d step=%d %r(%s) vs %r(%s): base %d -> %d (d=%d)" % (x,b["at"][1]-a["at"][1],a["s"][:28],a["fn"],b["s"][:28],b["fn"],ba,bb,bb-ba))
    print()
