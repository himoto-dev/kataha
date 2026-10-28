"""Build the English deck. Run: python build_en.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slidekit import *

OUT = os.path.dirname(os.path.abspath(__file__))
TOTAL = 6
T = lambda n, l: footer(d, n, TOTAL, l)

# 01 --------------------------------------------------------------
im, d = slide()
jline(d,110,240,"kChat desktop",28,BLUE)
jline(d,110,340,"From a web page to Node execution",62,FG,True)
jline(d,110,404,"one chain, three defects, measured link by link",28,DIM)
box(d,110,450,1700,2,fill=LINE,outline=LINE,r=0,width=1)
Y,Hh=500,220
box(d,110,Y,520,Hh,fill=(30,12,12),outline=RED,r=14,width=3)
jline(d,140,Y+44,"CVSS 3.1",20,DIM); jline(d,140,Y+150,"9.6",92,RED,True)
mline(d,140,Y+192,"AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",15,DIM)
box(d,660,Y,520,Hh,fill=PANEL,outline=LINE,r=14)
jline(d,690,Y+44,"if you score S:U instead",20,DIM); jline(d,690,Y+150,"8.8",92,FG,True)
mline(d,690,Y+192,"same vector, unchanged scope",15,DIM)
box(d,1210,Y,600,Hh,fill=PANEL,outline=LINE,r=14)
jline(d,1240,Y+44,"what the chain reaches",20,DIM)
jline(d,1240,Y+96,"require() on the host",34,RED,True)
jline(d,1240,Y+144,"read the session token",24,FG)
jline(d,1240,Y+180,"replace the persisted server list",24,FG)
jline(d,110,800,"Infomaniak desktop-kChat   -   YesWeHack, infomaniak-bug-bounty-program",24,DIM)
jline(d,110,844,"every link labelled: measured in a harness, or read from source",20,DIM)
T(1,"kataha"); im.save(OUT+"/01-title.png")

# 02 --------------------------------------------------------------
im, d = slide()
jline(d,110,120,"Three defects, each small on its own",40,FG,True)
jline(d,110,164,"they compose",28,DIM)
cols=[("1",["No origin enforcement",""],[("server view preload = externalAPI.js",0),("will-navigate rejects only unparseable",0),("URLs and non-http(s) schemes",0),("NO will-redirect handler at all",1)],"webContentEvents.ts:77-87",GREEN,"measured"),
 ("2",["The bridge authenticates","a page to itself"],[("if (origin !== window.location.origin)",0),("    return;",0),("cross-frame blocked; same-window passed",0),("whatever its origin",0)],"externalAPI.ts:253-255",GREEN,"measured"),
 ("3",["update-teams trusts the URL",""],[("handler discards its event",0),("installs the list, removes configured",0),("servers, persists, becomes current",0),("isValidURL exists at url.ts:25 - uncalled",0)],"initialize.ts:320,339",AMBER,"source")]
TOP,CH=230,404; x=110
for num,heads,lines,ref,colour,kind in cols:
    w=540
    box(d,x,TOP,w,CH,fill=PANEL,outline=LINE,r=14)
    box(d,x,TOP,w,8,fill=colour,outline=colour,r=4,width=1)
    jline(d,x+30,TOP+70,num,50,colour,True)
    for i,h in enumerate(heads):
        if h: jline(d,x+90,TOP+66+i*36,h,28,FG,True)
    # distribute the lines between the heading block and the reference row, so a
    # 4-line card and a 5-line card both fill their box instead of leaving a void
    first = TOP + 178
    last  = TOP + CH - 76
    step  = min(36, (last - first) / max(1, len(lines) - 1))
    yy = first
    for s,red in lines:
        mixed(d,x+30,yy,s,19,17,RED if red else FG); yy += step
    mline(d,x+30,TOP+CH-56,ref,16,DIM)
    chip(d,x+w-30,TOP+CH-50,kind,colour); x+=580
jline(d,110,706,"the consequence is not three findings - it is one path",28,BLUE,True)
mixed(d,110,752,"a page from an arbitrary origin  ->  the bridge passes its own-origin message",24,20,DIM)
mixed(d,110,790,"->  update-teams installs an attacker server  ->  the call window runs its script",24,20,DIM)
T(2,"the three defects"); im.save(OUT+"/02-defects.png")

# 03 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"The chain, seven links",40,FG,True)
jline(d,110,154,"green = measured in a harness    amber = read from source",20,DIM)
links=[("1","a page from a foreign origin","holds the externalAPI preload",GREEN,"measured"),
 ("2","the bridge guard passes it","origin === window.location.origin",GREEN,"measured"),
 ("3","update-teams delivers","an attacker-chosen server URL to ipcMain",GREEN,"measured"),
 ("4","updateTeamsHandler","discards its event, installs the list",AMBER,"source"),
 ("5","manageServersReceivedHandler","adds it, removes the locals, persists",AMBER,"source"),
 ("6","getCurrentServer()","returns the attacker server",GREEN,"measured"),
 ("7","the call window","loads currentServer.url + /static/kmeet.js",GREEN,"measured")]
y=180
for num,head_,sub,colour,kind in links:
    box(d,110,y,1180,96,fill=PANEL,outline=LINE,r=10)
    box(d,110,y,6,96,fill=colour,outline=colour,r=3,width=1)
    jline(d,150,y+62,num,32,colour,True)
    jline(d,200,y+42,head_,26,FG,True)
    mixed(d,200,y+74,sub,18,16,DIM)
    chip(d,1260,y+33,kind,colour); y+=108
box(d,110,940,1180,76,fill=(40,12,12),outline=RED,r=10,width=3)
jline(d,150,992,"->  executes with require()  =  code execution at the user's privileges",26,RED,True)
box(d,1340,180,470,300,fill=(40,30,10),outline=AMBER,r=14,width=3)
jline(d,1372,222,"NOT MEASURED",26,AMBER,True)
jline(d,1372,262,"how a foreign page",24,FG); jline(d,1372,296,"gets into the view",24,FG)
jline(d,1372,340,"candidates, none tested:",20,DIM)
for i,c in enumerate(["server-side redirect","HTML injection in a post","a link without target=_blank","a future navigation feature"]):
    jline(d,1372,372+i*28,"- "+c,18,DIM)
box(d,1340,510,470,220,fill=PANEL,outline=BLUE,r=14,width=2)
jline(d,1372,548,"already fixed here",26,BLUE,True)
mline(d,1372,584,"viewManager.ts:355",17,DIM)
for i,ln in enumerate(['"IK: security fix (VDP -',' improper access control /',' RCE): never offer to add',' an unknown server from a',' deeplink."']):
    mline(d,1372,614+i*24,ln,16,FG)
box(d,1340,750,470,90,fill=(40,30,10),outline=AMBER,r=12,width=2)
jline(d,1372,806,"this path uses no deeplink",19,AMBER)
T(3,"the chain"); im.save(OUT+"/03-chain.png")

# 04 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"The sink, and the controls that prove it",40,FG,True)
jline(d,110,154,"four runs: the chain, a negative control, and two that remove only the execution",26,DIM)
rows=[("A","nodeIntegration:true   contextIsolation:false   webSecurity:false","SCRIPT-LOADED  ->  NODE-RAN","require === 'function'   /tmp/KMEET-SINK-PROOF == 'ran'",RED,"the chain"),
 ("B","same, message suppressed","title ''   scripts []","no proof file",GREEN,"negative control"),
 ("C","only nodeIntegration:false","script loads, NO-NODE","require undefined",GREEN,"the sink is nodeIntegration"),
 ("D","nodeIntegration:false, contextIsolation on","same as C","require undefined",GREEN,"confirms C")]
y=200
for tag,cfg,outcome,detail,colour,note in rows:
    box(d,110,y,1700,118,fill=PANEL,outline=colour if tag=="A" else LINE,r=12,width=3 if tag=="A" else 2)
    jline(d,150,y+78,tag,42,colour,True)
    mixed(d,215,y+46,cfg,21,19,FG)
    mixed(d,215,y+88,detail,18,16,DIM)
    mixed(d,1060,y+52,outcome,24,20,colour)
    jline(d,1060,y+90,note,19,DIM); y+=134
box(d,110,760,1700,150,fill=(16,26,16),outline=GREEN,r=12,width=2)
jline(d,150,808,"C and D are the reason this is a finding and not a coincidence",28,GREEN,True)
jline(d,150,852,"flipping one window preference removes the execution while the script still loads.",24,FG)
jline(d,150,888,"the load is not the bug - the execution is.",24,DIM)
mixed(d,110,966,"call.html:5 sets only img-src, style-src and media-src - no script-src, no default-src",19,17,AMBER)
jline(d,110,1000,"the application's own CSP does not stop the sink",20,DIM)
T(4,"the sink"); im.save(OUT+"/04-sink.png")

# 05 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"What is measured, and what is not",40,FG,True)
jline(d,110,154,"the distinction is in the report, so it belongs on the slide",28,DIM)
box(d,110,220,830,600,fill=(14,26,16),outline=GREEN,r=14,width=3)
jline(d,150,272,"MEASURED IN A HARNESS",38,GREEN,True)
jline(d,150,308,"the harness showed these. links 4 and 5 are source-only and are not in this list.",20,DIM)
measured=["a foreign page holds the preload","a 302 lands on the foreign origin","the token is read from that page",
 "the guard passes its own-origin message","update-teams reaches ipcMain",
 "the installed server becomes current","the call window executes the script"]
y=356
for m in measured:
    mixed(d,150,y,"+ "+m,24,20,FG); y+=52
box(d,150,720,750,2,fill=LINE,outline=LINE,r=0,width=1)
jline(d,150,742,"and the remediation:",20,DIM)
mixed(d,185,776,"+ the fix blocks the redirect",24,20,GREEN)
box(d,980,220,830,600,fill=(38,28,8),outline=AMBER,r=14,width=3)
jline(d,1020,272,"NOT MEASURED",38,AMBER,True)
notm=[("the route into the view","no traffic is sent to Infomaniak"),
 ("the packaged application","harnesses replicate the paths, not the app"),
 ("browserOnly packaging","nulls the preload; not measured")] if True else [
 ("外部ページをビューに入れる経路","Infomaniak へ通信を送らない方針"),
 ("パッケージ版アプリの実行","ハーネスは経路を再現し、アプリではない"),
 ("browserOnly パッケージング","preload を null にする。未測定")]
# spread the three bullets over the card, and anchor the closing note to its foot,
# so the column does not end 133px short of the box it lives in
y=356
for m,sub in notm:
    mixed(d,1020,y,"- "+m,24,20,FG); jline(d,1055,y+30,sub,19,DIM); y+=112
jline(d,1020,700,"why this is stated, not hidden:",24,BLUE,True)
jline(d,1055,738,"a triager finds it anyway,",24,FG)
jline(d,1055,772,"and then doubts the rest",24,FG)
jline(d,110,884,"the harness measured the chain end to end; links 4 and 5 are source-only, and the entry route is unmeasured.",22,DIM)
T(5,"measured vs not"); im.save(OUT+"/05-honesty.png")

# 06 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"Remediation, and what it costs",40,FG,True)
fixes=[("1","will-redirect on the server view","deny a main-frame redirect to any origin but the configured server's","and the same host comparison in generateWillNavigate","VERIFIED",GREEN),
 ("2","anchor the bridge to the server origin","not to the page's own origin, and validate the sender","","not applied",AMBER),
 ("3","validate the URL in updateTeamsHandler","isValidURL already exists at url.ts:25 and is not called","","not applied",AMBER)]
y=190
for num,head_,l1,l2,state,colour in fixes:
    box(d,110,y,1180,150,fill=PANEL,outline=LINE,r=12)
    jline(d,150,y+88,num,38,colour,True)
    mixed(d,200,y+50,head_,26,22,FG)
    mixed(d,200,y+88,l1,19,17,DIM)
    if l2: mixed(d,200,y+118,l2,19,17,DIM)
    chip(d,1260,y+58,state,colour); y+=170
box(d,1340,190,470,300,fill=(12,22,34),outline=BLUE,r=14,width=2)
jline(d,1372,234,"the fix, run",26,BLUE,True)
for i,ln in enumerate(["WILL-REDIRECT-BLOCK #1","  url=http://127.0.0.1:4102/","      attacker.html","","302 with preventDefault","  outcome=NO-NAVIGATION","  page still on :4101"]):
    mline(d,1372,274+i*30,ln,16,FG if i<3 else GREEN)
box(d,1340,520,470,250,fill=PANEL,outline=LINE,r=14)
jline(d,1372,562,"what a fix buys",26,FG,True)
for i,ln in enumerate(["the token read stops","the server list cannot be","  replaced by a page","the call window never loads","  a foreign script"]):
    jline(d,1372,606+i*30,ln,20,DIM)
jline(d,110,790,"one line of the three is verified - the other two are recommendations",24,DIM)
jline(d,110,832,"saying which is which is the difference between a report and a wish",20,DIM)
T(6,"remediation"); im.save(OUT+"/06-remediation.png")

print("built 6 English slides ->", OUT)
