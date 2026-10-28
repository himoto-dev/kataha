"""Build the Japanese deck. Run: python build_ja.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slidekit import *

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ja")
os.makedirs(OUT, exist_ok=True)
TOTAL = 6
T = lambda n, l: footer(d, n, TOTAL, l)

# 01 --------------------------------------------------------------
im, d = slide()
jline(d,110,240,"kChat desktop",28,BLUE)
jline(d,110,340,"ウェブページから Node 実行まで",62,FG,True)
jline(d,110,404,"1本の鎖、3つの欠陥、リンク単位で実測",28,DIM)
box(d,110,450,1700,2,fill=LINE,outline=LINE,r=0,width=1)
Y,Hh=500,220
box(d,110,Y,520,Hh,fill=(30,12,12),outline=RED,r=14,width=3)
jline(d,140,Y+44,"CVSS 3.1",20,DIM); jline(d,140,Y+150,"9.6",92,RED,True)
mline(d,140,Y+192,"AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",15,DIM)
box(d,660,Y,520,Hh,fill=PANEL,outline=LINE,r=14)
jline(d,690,Y+44,"S:U と採る場合",20,DIM); jline(d,690,Y+150,"8.8",92,FG,True)
mixed(d,690,Y+192,"同じベクタ、スコープのみ変更",18,15,DIM)
box(d,1210,Y,600,Hh,fill=PANEL,outline=LINE,r=14)
jline(d,1240,Y+44,"鎖が到達するもの",20,DIM)
jline(d,1240,Y+96,"require() による実行",34,RED,True)
jline(d,1240,Y+144,"セッショントークンの窃取",24,FG)
jline(d,1240,Y+180,"永続サーバーリストの書き換え",24,FG)
jline(d,110,800,"Infomaniak desktop-kChat   —   YesWeHack, infomaniak-bug-bounty-program",24,DIM)
jline(d,110,844,"全リンクに「ハーネスで実測」か「ソースから読解」かを明記",20,DIM)
T(1,"kataha"); im.save(OUT+"/01-title.png")

# 02 --------------------------------------------------------------
im, d = slide()
jline(d,110,120,"3つの欠陥 — 個々は小さい",40,FG,True)
jline(d,110,164,"合成すると RCE になる",28,DIM)
cols=[
 ("1",["オリジン検証が無い",""],[("preload = externalAPI.js",0),("will-navigate は解析不能URLと",0),("非 http(s) スキームのみ拒否",0),("will-redirect は一切無い",1)],"webContentEvents.ts:77-87",GREEN,"実測"),
 ("2",["ブリッジがページ自身を","認証している"],[("if (origin !== window.location.origin)",0),("    return;",0),("別フレームは遮断、自windowは通過",0),("オリジンが何であれ",0)],"externalAPI.ts:253-255",GREEN,"実測"),
 ("3",["update-teams がURLを信頼",""],[("イベントを捨ててリストを設置",0),("既存サーバーを削除し永続化",0),("そのまま current にする",0),("isValidURL は在るが呼ばれていない",1)],"initialize.ts:320,339",AMBER,"ソース"),
]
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
    chip(d,x+w-30,TOP+CH-50,kind,colour)
    x+=580
jline(d,110,706,"結果は3つの発見ではなく、1本の経路",28,BLUE,True)
mixed(d,110,752,"外部オリジンのページ  →  ブリッジが自オリジンのメッセージを通す",24,20,DIM)
mixed(d,110,790,"→  update-teams が攻撃者サーバーを注入  →  通話ウィンドウがスクリプトを実行",24,20,DIM)
T(2,"3つの欠陥"); im.save(OUT+"/02-defects.png")

# 03 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"攻撃鎖 — 7リンク",40,FG,True)
jline(d,110,154,"緑＝ハーネスで実測　　橙＝ソースから読解",20,DIM)
links=[("1","外部オリジンのページ","externalAPI preload を保持する",GREEN,"実測"),
 ("2","ブリッジのガードを通る","origin === window.location.origin",GREEN,"実測"),
 ("3","update-teams が渡す","攻撃者のサーバーURLを ipcMain へ",GREEN,"実測"),
 ("4","updateTeamsHandler","イベントを捨ててリストを設置",AMBER,"ソース"),
 ("5","manageServersReceivedHandler","追加し、既存を削除し、永続化",AMBER,"ソース"),
 ("6","getCurrentServer()","攻撃者サーバーを返す",GREEN,"実測"),
 ("7","通話ウィンドウ","currentServer.url + /static/kmeet.js を読む",GREEN,"実測")]
y=180
for num,head_,sub,colour,kind in links:
    box(d,110,y,1180,96,fill=PANEL,outline=LINE,r=10)
    box(d,110,y,6,96,fill=colour,outline=colour,r=3,width=1)
    jline(d,150,y+62,num,32,colour,True)
    jline(d,200,y+42,head_,26,FG,True)
    mixed(d,200,y+74,sub,18,16,DIM)
    chip(d,1260,y+33,kind,colour); y+=108
box(d,110,940,1180,76,fill=(40,12,12),outline=RED,r=10,width=3)
jline(d,150,992,"→  require() で実行 = 被害者の権限で任意コード実行",28,RED,True)
box(d,1340,180,470,300,fill=(40,30,10),outline=AMBER,r=14,width=3)
jline(d,1372,222,"未測定",28,AMBER,True)
jline(d,1372,262,"外部ページをビューに",24,FG); jline(d,1372,296,"入れる経路",24,FG)
jline(d,1372,340,"候補（いずれも未試行）:",20,DIM)
for i,c in enumerate(["サーバー側リダイレクト","投稿へのHTMLインジェクション","target=_blank の無いリンク","将来のナビゲーション機能"]):
    jline(d,1372,372+i*28,"・"+c,18,DIM)
box(d,1340,510,470,220,fill=PANEL,outline=BLUE,r=14,width=2)
jline(d,1372,548,"このクラスは既に修正済み",26,BLUE,True)
mline(d,1372,584,"viewManager.ts:355",17,DIM)
for i,ln in enumerate(['"IK: security fix (VDP -',' improper access control /',' RCE): never offer to add',' an unknown server from a',' deeplink."']):
    mline(d,1372,614+i*24,ln,16,FG)
box(d,1340,750,470,90,fill=(40,30,10),outline=AMBER,r=12,width=2)
jline(d,1372,806,"今回の経路は deeplink を通らない",19,AMBER)
T(3,"攻撃鎖"); im.save(OUT+"/03-chain.png")

# 04 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"シンクと、それを証明する対照",40,FG,True)
jline(d,110,154,"4回の実行 — 鎖、負の対照、そして実行だけを消す2つ",28,DIM)
rows=[("A","nodeIntegration:true   contextIsolation:false   webSecurity:false","SCRIPT-LOADED → NODE-RAN","require === 'function'   /tmp/KMEET-SINK-PROOF == 'ran'",RED,"攻撃鎖"),
 ("B","同じ設定、メッセージを抑止","title ''   scripts []","証明ファイルなし",GREEN,"負の対照"),
 ("C","nodeIntegration:false のみ","スクリプトは読まれるが NO-NODE","require undefined",GREEN,"シンクは nodeIntegration"),
 ("D","nodeIntegration:false + contextIsolation 有効","C と同じ","require undefined",GREEN,"C の確認")]
y=200
for tag,cfg,outcome,detail,colour,note in rows:
    box(d,110,y,1700,118,fill=PANEL,outline=colour if tag=="A" else LINE,r=12,width=3 if tag=="A" else 2)
    jline(d,150,y+78,tag,42,colour,True)
    mixed(d,215,y+46,cfg,21,19,FG)
    mixed(d,215,y+88,detail,18,16,DIM)
    mixed(d,1060,y+52,outcome,24,20,colour)
    jline(d,1060,y+90,note,19,DIM); y+=134
box(d,110,760,1700,150,fill=(16,26,16),outline=GREEN,r=12,width=2)
jline(d,150,808,"C と D があるから、これは偶然ではなく発見だ",28,GREEN,True)
jline(d,150,852,"ウィンドウ設定を1つ変えると、スクリプトは読まれたまま実行だけが消える。",24,FG)
jline(d,150,888,"読み込みが脆弱性なのではなく、実行が脆弱性。",24,DIM)
mixed(d,110,966,"call.html:5 は img-src / style-src / media-src のみ — script-src も default-src も無い",19,17,AMBER)
jline(d,110,1000,"アプリ自身の CSP はシンクを止めない",20,DIM)
T(4,"シンク"); im.save(OUT+"/04-sink.png")

# 05 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"何を測り、何を測っていないか",40,FG,True)
jline(d,110,154,"報告書に書いてある区別だから、スライドにも載せる",28,DIM)
box(d,110,220,830,600,fill=(14,26,16),outline=GREEN,r=14,width=3)
jline(d,150,272,"ハーネスで実測",40,GREEN,True)
jline(d,150,308,"ハーネスが示したもの。リンク4と5はソースのみで、この一覧には無い。",20,DIM)
measured=["外部ページが preload を保持","302 が外部オリジンに着地","そのページからトークンを読める",
 "ガードが自オリジンのメッセージを通す","update-teams が ipcMain に到達",
 "設置されたサーバーが current になる","通話ウィンドウがスクリプトを実行"]
y=356
for m in measured:
    mixed(d,150,y,"+ "+m,24,20,FG); y+=52
box(d,150,720,750,2,fill=LINE,outline=LINE,r=0,width=1)
jline(d,150,742,"そして修正の検証:",20,DIM)
mixed(d,185,776,"+ 修正がリダイレクトを止める",24,20,GREEN)
box(d,980,220,830,600,fill=(38,28,8),outline=AMBER,r=14,width=3)
jline(d,1020,272,"未測定",40,AMBER,True)
notm=[("the route into the view","no traffic is sent to Infomaniak"),
 ("the packaged application","harnesses replicate the paths, not the app"),
 ("browserOnly packaging","nulls the preload; not measured")] if False else [
 ("外部ページをビューに入れる経路","Infomaniak へ通信を送らない方針"),
 ("パッケージ版アプリの実行","ハーネスは経路を再現し、アプリではない"),
 ("browserOnly パッケージング","preload を null にする。未測定")]
# spread the three bullets over the card, and anchor the closing note to its foot,
# so the column does not end 133px short of the box it lives in
y=356
for m,sub in notm:
    mixed(d,1020,y,"・"+m,24,20,FG); jline(d,1055,y+30,sub,19,DIM); y+=112
jline(d,1020,700,"なぜ隠さず書くか:",24,BLUE,True)
jline(d,1055,738,"Triager は必ず見つける。",24,FG)
jline(d,1055,772,"そのとき残り全部が疑われる",24,FG)
jline(d,110,884,"ハーネスは鎖を端から端まで測った。リンク4と5はソースのみ、侵入経路は未測定。",24,DIM)
T(5,"実測 / 未測定"); im.save(OUT+"/05-honesty.png")

# 06 --------------------------------------------------------------
im, d = slide()
jline(d,110,110,"修正と、その代償",40,FG,True)
fixes=[("1","サーバービューに will-redirect","設定サーバー以外への main-frame リダイレクトを拒否","generateWillNavigate にも同じホスト比較を","検証済み",GREEN),
 ("2","ブリッジを設定サーバーのオリジンに固定","ページ自身のオリジンではなく。送信者も検証する","","未適用",AMBER),
 ("3","updateTeamsHandler で URL を検証","isValidURL は url.ts:25 に既に存在し、呼ばれていない","","未適用",AMBER)]
y=190
for num,head_,l1,l2,state,colour in fixes:
    box(d,110,y,1180,150,fill=PANEL,outline=LINE,r=12)
    jline(d,150,y+88,num,38,colour,True)
    mixed(d,200,y+50,head_,26,22,FG)
    mixed(d,200,y+88,l1,19,17,DIM)
    if l2: mixed(d,200,y+118,l2,19,17,DIM)
    chip(d,1260,y+58,state,colour); y+=170
box(d,1340,190,470,300,fill=(12,22,34),outline=BLUE,r=14,width=2)
jline(d,1372,234,"修正を実行した結果",26,BLUE,True)
for i,ln in enumerate(["WILL-REDIRECT-BLOCK #1","  url=http://127.0.0.1:4102/","      attacker.html","","302 with preventDefault","  outcome=NO-NAVIGATION","  page still on :4101"]):
    mline(d,1372,274+i*30,ln,16,FG if i<3 else GREEN)
box(d,1340,520,470,250,fill=PANEL,outline=LINE,r=14)
jline(d,1372,562,"修正で失われるもの",26,FG,True)
for i,ln in enumerate(["トークン読み取りが止まる","ページがサーバーリストを","　書き換えられなくなる","通話ウィンドウが外部スクリプトを","　読まなくなる"]):
    jline(d,1372,606+i*30,ln,20,DIM)
jline(d,110,790,"3つのうち検証済みは1つ — 残り2つは提案",24,DIM)
jline(d,110,832,"どれがどれかを書くのが、報告書と願望の違い",20,DIM)
T(6,"修正"); im.save(OUT+"/06-remediation.png")

print("built 6 Japanese slides ->", OUT)
