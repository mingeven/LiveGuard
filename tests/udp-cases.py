"""Independent scenarios. Drive production reducer with tuple-level fixtures."""
exec(open("tests/v2-cases.py").read().split("reset(False)\nseries(34)")[0])
total=0
def init():
    global u,f,extra
    reset(False)
    u=f=0
    extra=""
def udp(v=6.5,tcp=6.5,*,goal="192.0.2.8:443",dest="192.0.2.8:443",client="2.4.6.8",owner=False,nat=False,off="0 0",hit=True,rule="unknown",id=422,cleanup=0,count=None,**kw):
    global u,f
    u=u+int(v*250000) if count is None else count
    f+=int(v*250000)
    src=client+":51111"
    x=f"Q 1 {goal} 10.0.2.10 {off} {cleanup}\nX ct\nH2 {rule}\nW {src} {dest} {dest} "+("10.0.2.10" if nat else client)+f":51111 {u} 40 0 {id}\n"
    if hit:x+=f"O {src} {dest} {f}\n"
    if owner:x+=f"G 10.0.2.10:2222 {peer}\nW 10.0.2.10:2222 {peer} {peer} 10.0.2.10:2222 {u} 50 0 33\n"
    return sample(tcp,flags=x+extra,conn=tcp>=0,**kw)
def repeat(k=7,*args,**kw):
    for _ in range(k): out=udp(*args,**kw)
    return out
def test(n,out,required="",fault="none",plan="none"):
    case(f"U{n:02d}",required,out,(fault,plan),required)
init()
test(1,series(34),"正常直播")
init()
test(2,repeat(tcp=-1,owner=True),"6.500/6.500")
init()
test(3,repeat(owner=True),"原生入口")
init()
test(4,repeat(),"可能封装")
test(5,repeat(3,0.15),"持续低速","udp_low")
init()
for i in range(6):udp()
for i in range(1,4):out=udp(tcp=0,q=i*200,r=i)
test(6,out,"发送积压","stall","cut")
init()
test(7,repeat(4,nat=True),"持续命中","udp_bypass")
init()
test(8,repeat(nat=True,goal="-"),"归属未知")
init()
repeat()
test(9,udp(dest="192.0.2.9:444"),"未匹配UDP")
init()
repeat()
test(10,repeat(4,nat=True,gen="new"),"持续命中","udp_bypass")
init()
test(11,repeat(4,nat=True,rule="changed"),"持续命中","udp_rules","apply")
init()
test(12,repeat(4,nat=True,rule="match",cleanup=1),"持续命中","udp_old","udpdel")
init()
test(13,repeat(nat=True,off="1 0"),"卸载软/硬=1/0")
init()
test(14,repeat(nat=True,off="1 1"),"计量受限")
init()
repeat()
assert "计量受限" in udp(count=0)[2]
test(15,udp(count=10**13),"计量受限")
init()
extra="W 2.4.6.7:51111 192.0.2.8:443 192.0.2.8:443 10.0.2.10:51111 88888 354 0 722\n"
test(16,repeat(),"6.500/?")
init()
test(17,repeat(7,40,dest="192.0.2.22:3389",nat=True),"归属未知")
init()
repeat()
test(18,repeat(5,0,tcp=0,pc=0),"持续低速","udp_low")
init()
repeat()
repeat(8,14,tcp=14)
test(19,repeat(),"UDP基准=6.500")
init()
repeat(4,nat=True)
test(20,udp(gen="new",nat=True),"人工维护")
init()
test(21,repeat(4,nat=True,rule="changed",path="drift"),"配置和运行","drift","apply")
init()
pending="F 1000-a 1000 passwall-reload timeout generation 6.5 udp_rules"
test(22,repeat(incoming=pending),"恢复失败")
init()
test(23,repeat(nat=True,hit=False),"WAN映射待核查")
init()
test(24,repeat(tcp=-1,pc=0,incoming=pending.replace("timeout","submitted")),"UDP恢复未知")
print("TOTAL",total)

