"""Synthetic samples go through the installed AWK reducer, including missing counters."""
from pathlib import Path
import subprocess
import tempfile
import os
import time

base = Path(__file__).resolve().parents[1]
os.chdir(base)
tmp = tempfile.TemporaryDirectory()
state = Path(tmp.name)
program = (base/"src/v2-engine.sh").read_text().split('awk -v dir="$STATE" \'\n',1)[1].split("\n    }' \"$@\"",1)[0] + "\n    }"
peer = "8.8.8.8:443"
seed = ""
index = 0
total = 0
def sample(rate=6.5, *, pc=6.5, lane=None, ack=True, q=0, r=0, flags="", path="aligned", mode="read", ip="8.8.8.8",
           port=443, target=peer, wan="up", gen="generation", pid=222, dns="-", forbidden="-", pause=0, mem=30720,
           incoming="", stamp=None, client="2.4.6.8", conn=True, counter=None, iface=1, wall=None, extra="", active=1):
    global seed, index, sent, received, uplink
    index+=1
    now=1000+index*2 if stamp is None else stamp
    sent+=round(rate*250000)
    received+=round(pc*250000)
    uplink+=round((lane if lane is not None else rate)*250000)
    if counter is not None:
        sent=counter
    data=f"""M {now} {gen} node entry.test {port} sing-box {pid} 684 {path} {mode} {pause} {client} {forbidden} {active} 1 registered dhcp little
I {wan} listed {mem} 200 10000 {received} {uplink} 1000 {iface} 2
A {now} {ip}
R {dns}
H -
{flags}
{incoming}
{extra}
"""
    if conn:
        data+=f"T {target} 222 10.0.2.10:61952 {q} {int(q>0)} {r}\n"
        if ack:
            data+=f"S 222 10.0.2.10:61952 {target} {sent} 1200 12 {r}\n"
    if pc>=0:
        data+=f"L 2.4.6.8:60000 555 192.168.1.1:1041\nS 555 192.168.1.1:1041 2.4.6.8:60000 0 {received} 1 0\n"
    result=subprocess.run(["awk","-v",f"dir={state}",program],input=data+seed,text=True,capture_output=True,check=True)
    seed=result.stdout
    view=(state/"view.tmp").read_text()
    result=(state/"decision.tmp").read_text().split()
    return result[1],result[2],view


def case(code, text, outcome, expected, required="", forbidden=""):
    global total
    fault,plan,view=outcome
    assert (fault,plan)==expected and required in view and (not forbidden or forbidden not in view), (code,text,view)
    total+=1
    print("PASS",code,text,fault,plan,view.splitlines()[0],view.splitlines()[1])


def reset(warm=True):
    global seed,index,sent,received,uplink
    seed,index,sent,received,uplink=initial if warm else ("",0,0,0,0)


def series(n, rate=6.5, **opts):
    for i in range(n):
        last=sample(rate,**opts)
    return last


reset(False)
series(34)
initial=seed,index,sent,received,uplink
for rate in (0.3,0.5,0.9):
    reset()
    case("A01",str(rate),series(5,rate),("fallback","apply"),"基准=6.500")
reset()
for i in range(1,4):
    result=sample(0,q=i*1000,r=i)
case("A02","ACK冻结",result,("stall","cut"))
reset()
case("A03","新探测成功",series(5,0.5,flags="U generation 1070 open socks-http"),("fallback","apply"),"socks-http")
reset()
for i in range(1,4):
    result=sample(0.5,q=i*100,r=i)
case("A04","重传和积压",result,("collapse","apply"))
reset()
case("A05","同PID",series(5,0.5),("fallback","apply"),"PID=222")
reset()
case("A06","端口超时",series(3,conn=False,flags="Y 8.8.8.8:443 2"),("port","none"))
pending="F 1070-1 1070 passwall-restart submitted generation 6.5 fallback"
reset()
case("A07","重应用仍断",series(33,0,conn=False,flags="Y 8.8.8.8:443 2",incoming=pending),("port","none"),"恢复失败")
reset()
case("A08","双侧掉速",series(5,0.5,pc=0.5),("fallback","apply"))
reset()
case("A09","WAN被掩盖",series(5,0.5,lane=12),("fallback","apply"),"12.000")
reset()
case("B01","单A变更",series(2,dns="9.9.9.9"),("dns","flush"))
case("B01","旧IP滞留",series(3,ip="9.9.9.9",dns="9.9.9.9"),("old","cut"))
reset()
case("B02","多A",series(5,ip="9.9.9.9 8.8.8.8",dns="9.9.9.9"),("none","none"))
reset()
case("B03","配置漂移",series(2,path="drift"),("drift","apply"))
reset()
case("B04","端口变化",series(4,port=9443,gen="switch",dns="8.8.8.8"),("old_port","apply"))
reset()
case("B05","更换终端",sample(0.4,gen="next",client="192.168.22.5"),("none","none"),"基准=?")
reset()
case("B06","禁止的落地",sample(extra="T 9.9.9.9:8530 888 10.0.2.10:61000 0 0 0",forbidden="9.9.9.9:8530"),("direct","cut"))
reset()
case("B07","重应用期旁路告警",sample(incoming=pending,extra="T 9.9.9.9:8530 888 10.0.2.10:61000 0 0 0",forbidden="9.9.9.9:8530"),("direct","none"),"路径待核实")
reset()
case("B08","禁止IPv6",sample(flags="V 2"),("ipv6","none"))
reset()
case("B09","变更优先",sample(path="drift",gen="new"),("none","none"),"人工维护")
reset(False)
case("C01","空闲",series(50,0,pc=0,conn=False),("none","none"),"未开播")
reset()
case("C02","下播静默",series(5,0,pc=0),("severe","none"),"下播")
case("C02","下播完成",series(4,0,pc=0,conn=False),("none","none"),"未开播")
reset()
case("C03","连麦",series(50,14),("none","none"),"高带宽")
case("C04","回到单播",series(3,6.5),("none","none"),"基准=6.500")
reset()
case("C05","短波动",series(2,0.4),("severe","none"))
case("C05","恢复",sample(),("none","none"))
reset(False)
case("C06","冷启动",sample(),("none","none"),"基准=?")
case("C07","无基线端口失败",series(3,conn=False,flags="Y 8.8.8.8:443 2"),("port","none"))
reset()
case("C08","单探测失效",sample(flags="U generation 1070 unconfirmed failed"),("none","none"))
reset()
case("D01","同节点回升",series(3,incoming=pending),("none","none"),"业务流量恢复推断")
reset()
case("D02","原连接退出后新流",series(4,incoming=pending.replace("passwall-restart","ss"),pid=234),("none","none"),"业务流量恢复推断")
reset()
case("D03","核心退出",series(2,path="missing",conn=False,pid="-"),("core","apply"))
case("D03","新核心",series(4,incoming=pending,pid=224),("none","none"),"业务流量恢复推断")
reset()
case("D04","重载后有流",series(4,incoming=pending.replace("restart","reload")),("none","none"),"业务流量恢复推断")
reset()
case("D05","低速未恢复",series(32,0.5,incoming=pending),("fallback","none"),"恢复失败")
reset()
case("D06","无新流",series(33,0,pc=0,conn=False,incoming=pending),("none","none"),"尚未确认")
reset()
case("D07","并发故障",series(5,0.5,flags="V 1",path="drift"),("ipv6","none"))
reset()
case("D08","冷却",series(20,0.4,incoming=pending),("fallback","none"))
reset()
case("D09","执行超时",sample(incoming=pending.replace("submitted","timeout")),("none","none"),"恢复失败")
reset()
case("D10","WAN断",series(6,0.4,wan="down"),("wan","none"))
reset()
case("D11","人工停用",series(8,0.3,path="off"),("fallback","none"),"人工维护")
reset()
case("E03","无ss",sample(ack=False),("none","none"),"入口Mbps=?")
reset()
case("E05","卸载造成缺数",series(5,ack=False,lane=0),("none","none"),"入口Mbps=?")
reset()
case("E06","回绕",sample(counter=1),("none","none"),"入口Mbps=?")
reset()
case("E07","读表失败",sample(mode="unknown",conn=False),("none","none"),"入口Mbps=?")
reset()
case("E08","单调间隔跳变",sample(stamp=1190),("none","none"),"基准=?")
reset()
case("E09","接口重建",sample(iface=9,pid=230),("none","none"),"基准=?")
reset()
case("E10","内存压力",series(5,0.4,mem=2000),("pressure","none"))
reset()
case("F12","无面板",series(5,0.3),("fallback","apply"))
reset()
case("B01","刷新后旧连接", series(4,ip="9.9.9.9",dns="9.9.9.9",incoming=pending.replace("passwall-restart","flush").replace("fallback","dns")),("old","cut"))
reset(False)
for i in range(6):
    result=sample(ack=False,flags=f"N {peer} {i*1625000}")
case("E03","nft已有计数",result,("none","none"),"入口Mbps=6.500 来源=nft")
reset(False)
for i in range(11):
    result=sample(ack=False,flags=f"K 10.0.2.10:61952 {peer} {i*1625000}" if i%5==0 else "")
case("E03","低频CT",result,("none","none"),"入口Mbps=6.500 来源=ct")
reset(False)
series(6,ack=False)
for i in range(1,4):
    result=sample(0,ack=False,q=i*1000,r=i,pc=0)
case("E03","无ss积压",result,("stall","cut"))
reset()
second=f"T {peer} 777 10.0.2.10:61957 0 0 0\nS 777 10.0.2.10:61957 {peer} 1000 0 1 0"
sample(extra=second)
case("A01","多连接",series(5,0.5,extra=second),("fallback","apply"))
reset()
case("D08","同故障未恢复",series(90,0.5,incoming=pending),("fallback","none"))
reset()
case("D05","执行中禁止成功",series(5,incoming=pending.replace("submitted","started")),("none","none"),"快速恢复")
reset()
case("B08","未授权",series(5,0.5,active=0),("fallback","none"),"缺少专用代理")
reset(False)
series(6,ack=False)
case("E03","无计数双侧严重掉速",series(4,0.4,pc=0.4,ack=False),("aggregate","none"),"仅告警")
print("TOTAL",total)
