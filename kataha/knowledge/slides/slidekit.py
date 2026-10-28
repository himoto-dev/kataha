"""Slide kit - shared drawing helpers for both decks.

Two rules learned the hard way:

1. **Never choose a font by inspecting the string's content.** A string that
   contains "will-" is not necessarily ASCII: "will-navigate は解析不能URLと"
   drawn in Consolas renders every Japanese glyph as a hollow box. Split the
   string into runs and give each run a font that owns its glyphs.
2. **Place text by baseline, not by a fixed step.** Consolas 17 has ascent 13
   and Yu Gothic 19 has ascent 17, so a fixed +32 step makes Japanese lines
   sag 4px and the gaps wobble 36/32/28.
"""
import os
from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
BG=(13,17,23); PANEL=(22,27,34); LINE=(48,54,61); FG=(230,237,243); DIM=(139,148,158)
GREEN=(63,185,80); AMBER=(210,153,34); RED=(248,81,73); BLUE=(88,166,255)

JP_B="C:/Windows/Fonts/YuGothB.ttc"; JP_M="C:/Windows/Fonts/YuGothM.ttc"
MONO="C:/Windows/Fonts/consola.ttf"; MONO_B="C:/Windows/Fonts/consolab.ttf"
_cache={}
def F(kind, size):
    k=(kind,size)
    if k not in _cache:
        path={"jb":JP_B,"jm":JP_M,"m":MONO,"mb":MONO_B}[kind]
        _cache[k]=ImageFont.truetype(path,size)
    return _cache[k]

def slide():
    im=Image.new("RGB",(W,H),BG); return im, ImageDraw.Draw(im)

def box(d,x,y,w,h,fill=PANEL,outline=LINE,r=10,width=2):
    d.rounded_rectangle([x,y,x+w,y+h],radius=r,fill=fill,outline=outline,width=width)

def runs(s):
    """Split into (text, is_ascii) runs so each run gets a font that owns it."""
    out=[]
    for ch in s:
        a = ord(ch) < 128
        if out and out[-1][1]==a: out[-1][0]+=ch
        else: out.append([ch,a])
    return out

def mixed(d,x,baseline,s,jp_size,mono_size,colour=FG):
    for run,is_ascii in runs(s):
        f = F("m",mono_size) if is_ascii else F("jm",jp_size)
        d.text((x,baseline),run,font=f,fill=colour,anchor="ls")
        x += d.textlength(run,font=f)
    return x

def jline(d,x,baseline,s,size,colour=FG,bold=False):
    f=F("jb" if bold else "jm",size)
    d.text((x,baseline),s,font=f,fill=colour,anchor="ls")
    return x + d.textlength(s,font=f)

def mline(d,x,baseline,s,size,colour=DIM,bold=False):
    f=F("mb" if bold else "m",size)
    d.text((x,baseline),s,font=f,fill=colour,anchor="ls")
    return x + d.textlength(s,font=f)

def chip(d,xr,y,label,colour,size=19):
    """Right edge at xr. The label is placed by baseline, not by "mm": Yu Gothic's
    ascent/descent are asymmetric, so a middle anchor sits the ink 5px high inside
    the pill."""
    f=F("jm",size)
    w=d.textlength(label,font=f)+24
    box(d,xr-w,y,w,30,fill=(colour[0]//5,colour[1]//5,colour[2]//5),outline=colour,r=15,width=1)
    # Yu Gothic sits ~3px higher than Consolas at the same baseline, so a single
    # offset cannot centre both. Pick the offset from the label's script.
    dy = 23 if any(ord(c) > 127 for c in label) else 20
    d.text((xr-w/2,y+dy),label,font=f,fill=colour,anchor="ms")

def footer(d,n,total,label):
    """The page number is right-aligned: an "ls" anchor at W-70 put the text's
    left edge there, so "6 / 6" ran to x=1898 on a 1920 canvas."""
    f=F("m",19)
    d.text((W-70,H-40),"%d / %d"%(n,total),font=f,fill=DIM,anchor="rs")
    jline(d,70,H-40,label,19,DIM)
