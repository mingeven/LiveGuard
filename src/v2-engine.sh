# One reducer for live samples and replay. State contains no executable text.
# P numeric/session history, M topology, T/L owned sockets, S TCP_INFO, K conntrack,
# F action receipt, U diagnostic probe. A new snapshot commits via rename.
decide() {
    awk -v dir="$STATE" '
    function numeric(v) {return v ~ /^[0-9]+([.][0-9]+)?$/}
    function rate(v,old,dt) {
        if(!numeric(v) || !numeric(old) || v+0<old+0 || dt<=0 || dt>20) return -1
        return (v-old)*8/dt/1000000
    }
    function fmt(v) {return v<0?"?":sprintf("%.3f",v)}
    function remember(k,v) {if(v!="") print "P",k,v}
    function quantile(window,    i,j,n,x,a,b) {
        n=split(window,a,",")
        for(i=1;i<=n;i++){
            x=a[i]+0
            for(j=i;j>1 && b[j-1]>x;j--) b[j]=b[j-1]
            b[j]=x
        }
        return b[1+int((n-1)*0.35)]
    }
    function sample_flow(id,src,dst,kind,    key,total,dt,base,delta) {
        key=kind id "/" src SUBSEP dst
        if(ssSrc[id]==src && ssDst[id]==dst) {
            total=(kind=="rx"?rx[id]:ack[id])
            if(kind=="tx" && numeric(rtt[id]) && rtt[id]>peakRTT) peakRTT=rtt[id]
        } else total="-"
        base="ack"
        if(!numeric(total) && kind=="tx" && ((src SUBSEP dst) in tracked)){
            base="ct"; total=tracked[src SUBSEP dst]
        }
        if(!numeric(total)){
            if(same && prev["base" key]=="ct" && t-prev["time" key]<16){
                remember("time" key,prev["time" key]);remember("base" key,"ct");remember(key,prev[key])
            }
            return -1
        }
        remember("time" key,t); remember("base" key,base); remember(key,total)
        if(!same || prev["base" key]!=base) return -1
        dt=t-prev["time" key]
        delta=rate(total,prev[key],dt)
        if(kind=="tx" && delta>=0){
            if(base=="ct") ctRate=1
            if(dt>maxGap) maxGap=dt
        }
        return delta
    }
    function fail(label,action,why) {fault=label; plan=action; reason=why; phase="确认故障"}
    function logline(msg) {print msg >> (dir "/changes")}
    BEGIN {normal=2;idleSec=10;burst=1;drop=30;confirm=10;settle=12;OFS=" "; CONVFMT="%.12g"; OFMT="%.12g"; peakRTT=-1; source="unknown"; target="- - -"; plan="none"; fault="none"; reason="观察"; phase="初始化"}
    $1=="J"{normal=$2;idleSec=$3;burst=$4;drop=$5;confirm=$6;settle=$7;next}
    $1=="Q"{scan=1;goal=$3;wanIP=$4;sw=$5;hw=$6;cleanup=$7;next}
    $1=="X"{ctOK=1;next}
    $1=="G"{ownedUDP[$2 SUBSEP $3]=1;next}
    $1=="H2"{rule=$2;next}
    $1=="O"{forwards[$2 SUBSEP $3]=$4;fc[$2 SUBSEP $3]++;next}
    $1=="W"{ws[NR]=$2;wd[NR]=$3;reply[NR]=$4;wr[NR]=$5;wb[NR]=$6;wo[NR]=$8;wid[NR]=$9;next}
    $1=="P" {prev[$2]=$3;next}
    $1=="M" {
        t=$2; gen=$3; node=$4; host=$5; port=$6; core=$7; pid=$8; start=$9
        path=$10; readOK=($11=="read"); hold=$12; pc=$13; forbidden=$14; enabled=$15; reset=$16
        service=$17; proto=$18; endian=$19
        next
    }
    $1=="I" {wan=$2;lease=$3;mem=$4;count=$5;cap=$6;lanBytes=$7;upBytes=$8;downBytes=$9;devices=$10 "/" $11;next}
    $1=="C" {cpu=$2;idle=$3;next}
    $1=="A" {seq=$2;for(i=3;i<=NF && $i!="-";i++){answers[$i]=1;single=$i;na++};next}
    $1=="R" {if(NF==2 && $2!="-") alt=$2;next}
    $1=="H" {fixed=($2!="-");next}
    $1=="S" {ssSrc[$2]=$3;ssDst[$2]=$4;ack[$2]=$5;rx[$2]=$6;rtt[$2]=$7;ret[$2]=$8;next}
    $1=="Z" {protocols++;next}
    $1=="N" {counterIP=$2;counter=$3;next}
    $1=="K" {tracked[$2 SUBSEP $3]=$4;next}
    $1=="Y" {split($2,a,":");if(a[1] in answers && a[2]==port){syn++;if($3>0) tries++};next}
    $1=="V" {ipv6+=$2;next}
    $1=="T" {peer[$3]=$2;src[$3]=$4;q[$3]=$5;timer[$3]=$6;rto[$3]=$7;next}
    $1=="L" {split($2,a,":");if(pc==a[1] || (pc=="-" && a[1]~/^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.])/)) {
        if(!hostSeen[a[1]]++) hosts++
        client[$3]=$2;localEnd[$3]=$4};next}
    $1=="F" {serial=$2;issued=$3;method=$4;outcome=$5;receiptGen=$6;priorB=$7;original=$8;next}
    $1=="U" {if($2==gen && t-$3<=16){probe=$4;proxy=$5};next}
    END {
        if(!numeric(t) || gen=="" || wan=="") exit 1
        dt=t-prev["t"]
        stable=(prev["gen"]==gen && dt>0 && dt<=20)
        same=(stable && prev["devices"]==devices && prev["core"]==pid "/" start)
        if(same){
            lan=rate(lanBytes,prev["lan"],dt); up=rate(upBytes,prev["up"],dt); down=rate(downBytes,prev["down"],dt)
        } else lan=up=down=-1
        load=-1
        if(numeric(cpu) && numeric(prev["cpu"]) && cpu>prev["cpu"] && idle>=prev["idle"])
            load=100*(1-(idle-prev["idle"])/(cpu-prev["cpu"]))
        pressure=((numeric(mem) && mem<8192) || (cap>0 && numeric(count) && count/cap>=0.94))
        for(id in client){
            value=sample_flow(id,localEnd[id],client[id],"rx")
            if(value>=0){pcRate+=value; pcRead++}
        }
        if(!pcRead || hosts>1) pcRate=-1
        prevEndpoint=prev["endpoint"]
        if(na==1 && single ":" port!=prevEndpoint && prevEndpoint!="") old=prevEndpoint
        else if(stable) old=prev["old"]
        if(na==1) remember("endpoint",single ":" port)
        else if(prevEndpoint!="") remember("endpoint",prevEndpoint)
        if(stable && alt!="" && prev["alt"]==alt) confirms=prev["confirms"]+(seq!=prev["seq"])
        else confirms=(alt!="")
        remember("alt",alt);remember("seq",seq);remember("confirms",confirms)
        for(id in peer){
            dst=peer[id];split(dst,a,":")
            tuple=dst " " id " " src[id]
            if(!(a[1] in answers) || a[2]!=port){
                if(dst==forbidden && forbidden!="-" && na>0) direct=tuple
                if(dst==old && na==1){stale=tuple;staleCount++}
                unknown++
                continue
            }
            n++; if(!seen[dst]++) actual=actual (actual?",":"") dst
            value=sample_flow(id,src[id],dst,"tx")
            if(value>=0){total+=value;good++}
            key=id "/" src[id] "/" dst
            prior=prev["q" key]
            rising=(numeric(ret[id]) && numeric(prev["ret" key]) && ret[id]+0>prev["ret" key]+0)
            retries=(rto[id]>0 && rto[id]>prev["rto" key])
            if(same && dt<=4 && numeric(prior) && q[id]>0 && q[id]>=prior && timer[id]==1 && (retries || rising) && value<=0.15){
                streak=prev["stuck" key]+dt
                remember("stuck" key,streak)
                if(streak>longest){longest=streak;stalled=tuple}
            }
            remember("ret" key,ret[id]);remember("q" key,q[id]);remember("rto" key,rto[id])
            if(q[id]>maxQ) maxQ=q[id]
            if(rto[id]>maxR) maxR=rto[id]
            if(rising) retrans++
        }
        if(staleCount || na==0 || !readOK) remember("old",old)
        if(staleCount && prev["old"]==old && stable) residual=prev["residual"]+1
        remember("residual",residual)
        speed=-1
        if(n && good==n && readOK){
            speed=total; source=ctRate?"ct":"ack"
        }
        if(counterIP!="" && na==1 && counterIP==single ":" port){
            remember("rule",counterIP);remember("bytes",counter)
            if(same && readOK && n && speed<0 && prev["rule"]==counterIP){
                speed=rate(counter,prev["bytes"],dt)
                if(speed>=0){source="nft";maxGap=dt}
            }
        }
        if(same && prev["source"]!="" && source!="unknown" && prev["source"]!=source) same=0
        if(same){
            window=prev["window"]; B=prev["B"]+0; active=prev["active"]+0
            warm=prev["warm"]+0; silence=prev["silence"]+0
        }
        # Interface-only history is separate. It can corroborate sustained RTO,
        # never supplies an ACK result or authorizes reapply by itself.
        if(same){paired=prev["paired"]+0;pairAt=prev["pairAt"]+0; pairedB=prev["pairedB"]+0}
        if(n && speed<0 && lan>=0.7 && up>=0.7 && !longest && (pairedB<=0 || (lan>pairedB*0.5 && up>pairedB*0.5))){
            paired++;pairAt=t
            pairSpeed=(lan<up?lan:up)
            if(!pairedB) pairedB=pairSpeed
            else if(pairSpeed<pairedB*1.6) pairedB=0.9*pairedB+0.1*pairSpeed
        } else if(!n || t-pairAt>20) paired=pairedB=0
        if(paired>=4 && speed<0 && lan>=0 && up>=0 && lan<=pairedB*0.15 && up<=pairedB*0.15) rough=prev["rough"]+1
        remember("pairedB",pairedB);remember("rough",rough)
        remember("paired",paired);remember("pairAt",pairAt)
        if(speed>=0.7 && (B<=0 || speed>B*0.5) && !longest){
            warm++; active=t; silence=0
            if(B<=0 || (speed>=B*0.6 && speed<=B*1.6)){
                window=window (window?",":"") fmt(speed)
                if(split(window,vals,",")>45) sub(/^[^,]+,/,"",window)
                if(warm>=4) B=quantile(window)
            }
        }
        live=(warm>=4 && active>0 && (t-active<=40 || prev["intent"]>=3))
        ratio=(B>0 && speed>=0?speed/B:-1)
        severe=(live && ratio>=0 && ratio<=drop/100)
        demand=(pcRate>=0.3 || (n>0 && maxQ>0 && (maxR>0 || retrans)) || tries>0)
        if(!demand && (speed==0 || (!n && readOK && !syn))){
            silence+=dt
            if(silence>=14){live=0;warm=active=B=0;window=""}
        } else if(demand || speed>0) silence=0
        if(!live && active && t-active>40 && !demand){warm=active=B=0;window=""}
        if(severe && dt<=4 && maxGap<=4){
            bad=prev["bad"]+1;dur=prev["dur"]+dt;remember("dur",dur)
            if(demand) intent=prev["intent"]+1
            if(pcRate>=0.3 && (ratio<=0.15 || pcRate>=B*0.5)) pcIntent=prev["pcIntent"]+1
        }
        if(stable && path=="missing") absent=prev["absent"]+1
        if(stable && path=="drift") drift=prev["drift"]+1
        if(stable && syn && !n) connecting=prev["connecting"]+1
        if(!readOK || speed<0 || path!="aligned") phase="检测能力受限"
        if(paired>=4 && speed<0) phase="疑似直播_入口计数受限"
        if(readOK && na && !n && !syn && !live && !unknown) phase="未开播推断"
        if(live && ratio>0.5 && source!="ack") phase="持续流量_确认受限"
        if((n && !live && speed>0) || syn) phase="准备或重连"
        if(live && ratio>0.5 && path=="aligned" && source=="ack") phase=(ratio>1.6?"高带宽活动":"正常直播推断")
        if(live && ratio>=0 && ratio<=0.5){
            phase="疑似异常";fault=(ratio<=drop/100?"severe":(ratio<0.30?"major":"moderate"))
            reason="持续性或业务活动证据不足"
        }
        if(live && silence>0){phase="疑似下播";reason="静默保护"}
        if(rough>=3 && fault=="none"){phase="疑似异常";fault="aggregate";reason="两侧同时掉速，入口字节缺失，仅告警"}
        if(longest && fault=="none"){phase="疑似异常";fault="retrans";reason="观察同一连接积压"}
        if(na==0 && seq>0 && host!="-"){fault="dns";phase="检测能力受限";reason="本机A缺失"}
        if(wan=="down") fail("wan","none","上游链路中断")
        else if(ipv6) fail("ipv6","none","检测非回环IPv6，冻结恢复")
        else if(direct!=""){target=direct;fail("direct","cut","命中明确禁止的落地地址端口")}
        else if(absent>=2) fail("core","apply","主代理持续缺失")
        else if(drift>=2) fail("drift","apply","配置和运行入口不一致")
        else if(path=="aligned" && !fixed && confirms>=2 && (na==0 || (na==1 && alt!=single)))
            fail("dns","flush","独立单A连续确认")
        else if(staleCount && !fixed && na==1 && single==alt && confirms>=2 && residual>=2){
            split(stale,oldFlow," ");split(oldFlow[1],oldAddr,":")
            if(oldAddr[2]!=port && n>0) fail("old_port","none","新旧端口共存，保护人工切换")
            else if(oldAddr[2]!=port){target=stale;fail("old_port","apply","已核实旧端口残留且新入口未建连")}
            else {
            target=stale;fail("old","cut","旧入口退出且两源一致")}
        } else if(staleCount){phase="疑似异常";fault="old_candidate";reason="历史端点等待双源核实"}
        else if(connecting>=3 && tries && !n) fail("port","none","入口建连连续超时，保留原端口")
        else if(longest>=6 && (live || pcRate>=0.3 || (enabled && pc!="-" && paired>=4)) && (ratio<0 || ratio<=0.5)){
            target=stalled;fail("stall","cut","发送积压和重传连续增长")
        } else if(bad>=3 && dur>=6 && intent>=3 && (maxR>0 || retrans) && maxQ>0)
            fail("collapse","apply","严重掉速伴随TCP异常")
        else if(bad>=5 && dur>=confirm && pcIntent>=5 && source=="ack" && n>=1 && pc!="-")
            fail("fallback","apply","持续严重掉速且指定终端仍上传")
        # Rate domains never overlap. Track unchanged flow keys across sparse CT reads.
        ur=outer=-1
        if(same && prev["ut"] && t-prev["ut"]<=15){
            ut=prev["ut"];ub=prev["ub"];uw=prev["uw"];uk=prev["uk"];us=prev["us"]
            note=prev["note"];uf=prev["uf"];utarget=prev["utarget"];offs=prev["offs"]
            ul=prev["ul"];warn=prev["warn"];seenNat=prev["seenNat"]
        }
        if(!scan && ut){
            for(i in prev)if(i~/^udp:/)remember(i,prev[i])
        }
        if(scan){
            gap=t-ut;ut=t;ur=outer=-1;uf="";note="UDP不可测";offs=sw "/" hw
            if(ctOK)note="未匹配UDP"
            for(i in ws){
                split(ws[i],a,":");split(wr[i],b,":");split(wd[i],z,":")
                if(b[1]==wanIP && a[1]!=wanIP && reply[i]==wd[i] && !clients[a[1]]++)snatHosts++
                inner=(pc!="-" && pc==a[1] && goal==wd[i])
                out=((ws[i] SUBSEP wd[i]) in ownedUDP && z[1] in answers && z[2]==port)
                if(!inner && !out)continue
                key="udp:" ws[i] "/" wd[i] "/" wr[i] "/" wid[i]
                val=rate(wb[i],prev[key],gap)
                if(!same || wo[i] || hw==1 || sw==1 || gap>12 || val>10000)val=-1
                remember(key,wb[i])
                if(out){oc++;if(val>=0){osum+=val;og++}}
                if(!inner)continue
                ic++;uKey=key;uTuple=wd[i] " " wid[i] " " ws[i]
                if(val>=0){isum+=val;ig++}
                fk=ws[i] SUBSEP wd[i]
                fd=rate(forwards[fk],prev[key "f"],gap)
                remember(key "f",forwards[fk])
                if(val>0 && reply[i]==wd[i] && b[1]==wanIP && b[1]!=pc){
                    nat=1
                    if(fd>0 && fc[fk]==1)proof=1
                }
            }
            if(oc && oc==og)outer=osum
            if(ic && ic==ig)ur=isum
            if(snatHosts && !ic)note="聚合WAN映射来源" snatHosts "_归属未知"
            if(oc)note="原生UDP入口"
            if(ic){
                note=(oc?"UDP客户端与原生入口":(n?"TCP并存_可能封装":"UDP客户端"))
                if(nat)note="WAN映射待核查"
                if(ur<0)note="UDP计量受限"
            }
            if(ic!=1 || uk!=uKey || !same){ub=uw=ul=warn=seenNat="";us=0}
            uk=uKey;utarget=uTuple
            if(ur>=0.3 && (ub<=0 || ur>ub*0.5) && ic==1){
                if(!ub || ur<ub*1.6){
                    uw=uw (uw?",":"") fmt(ur)
                    if(split(uw,uv,",")>18)sub(/^[^,]+,/,"",uw)
                    if(length(uw) && split(uw,uv,",")>=4)ub=quantile(uw)
                }
            }
            if(ub>0 && ur>=0 && ur<=ub*drop/100)ul++;else ul=0
            if(ul>=2){uf="udp_low";note="UDP持续低速_需求待核"}
            if(proof && ic==1 && readOK && !ipv6 && pc!="-" && wan=="up" && path=="aligned" && sw==0 && hw==0)warn++
            else warn=0
            if(warn>=2){
                seenNat=1;uf="udp_bypass";note="指定代理目标持续命中WAN转发及SNAT"
                if(rule=="match" && uTuple~/ [1-9][0-9]* / && cleanup)uf="udp_old"
                else if(rule=="changed")uf="udp_rules"
            }
            if(!ctOK || sw==1 || hw==1)uf=""
            us=fmt(ur) "/" fmt(outer)
            if(ic==1)note=note "_" goal
        }
        if(ut && !n && fault=="none" && !hold && path!="off" && (uk!="" || outer>=0)){
            phase="UDP活动待核实"
            if(ur>0 || outer>0)phase="UDP传输中_送达未知"
        }
        if(ut){
            remember("ut",ut);remember("ub",ub);remember("uw",uw);remember("uk",uk);remember("us",us)
            remember("note",note);remember("uf",uf);remember("utarget",utarget);remember("offs",offs)
            remember("ul",ul);remember("warn",warn);remember("seenNat",seenNat)
        }
        if(uf!="" && (uf!="udp_low" || plan=="none") && !ipv6 && !direct && wan=="up" && fault!="core" && fault!="drift"){
            target=utarget
            fail(uf,(!scan?"none":uf=="udp_rules"?"apply":(uf=="udp_old"?"udpdel":"none")),note)
            if(uf=="udp_low")phase="疑似异常"
        }
        udpLine="UDP=" (ut?note:"未知") " 客户端/入口Mbps=" (ut?us:"?/?") " CT启动秒=" (ut?ut:"?") " 卸载软/硬=" (ut?offs:"?") " UDP基准=" fmt(ub>0?ub:-1)
        proposed=plan
        if(plan=="udpdel" && !cleanup)plan="none"
        if(path=="pinned"){phase="检测能力受限";reason="运行配置固定IP，需核实域名映射";plan="none"}
        if(!stable && prev["gen"]!="") {hold=1;reason="配置或采样代次变化"}
        if(hold || path=="off"){phase="人工维护或观察";plan="none";reason="维护、启动观察或用户停用"}
        else if(pressure){phase="检测能力受限";plan="none";reason="内存或连接跟踪压力";fault="pressure"}
        else if(plan!="none"){
            if(!enabled || (plan=="cut" && !reset)){reason="缺少专用代理恢复授权";plan="none"}
            else if(wan!="up" || (path!="aligned" && fault!="core" && fault!="drift")){
                reason="WAN或路径归属未核实";plan="none"
            }
        }
        if(serial!="" && receiptGen==gen && t-issued>=0 &&
           !(original=="udp_rules" && outcome=="submitted" && fault=="udp_old" && t-issued>=120) &&
           !(method=="flush" && outcome=="submitted" && fault=="old") && (t-issued<=120 ||
           (outcome!="denied" && fault==original && prev["resolved"]!=serial))){
            if(t-issued>120 && fault==original) reason="同故障未解除"
            plan="none"
            verify=(prev["serial"]==serial?prev["verify"]+0:0)
            if(path=="aligned" && service=="registered" && readOK && n && !ipv6 && !direct && !staleCount && uf=="" && original!~/^udp/ && wan=="up"){
                chain="代理入口已连接"
                if(source=="ack" && speed>0) chain="入口ACK进展"
                if(outcome=="submitted" && priorB>0 && source=="ack" && speed>=priorB*0.65 && !longest && pcRate>=0.3 && dt<=4 && pc!="-") verify++
                else verify=0
            } else {chain="路径待核实";verify=0}
            verifiedTime=(verify?dt+(verify>1?prev["vt"]:0):0)
            remember("vt",verifiedTime)
            if(original~/^udp/ && outcome=="submitted" && path=="aligned" && service=="registered"){
                chain=(uf!=""?"UDP路径仍异常":(ur>0 && (outer>0 || speed>0)?"UDP与入口有增量_关联待核":"UDP恢复未知"))
            }
            if(outcome=="denied") {reason="安全条件或能力不足";phase="检测能力受限"}
            else if(outcome=="timeout" || outcome=="failed"){phase="恢复失败";reason="操作失败或超时"}
            else if(outcome=="started"){phase="快速恢复";reason="动作执行中"}
            else if(verify>=3){phase="冷却保护";reason=(verifiedTime>=settle?"业务流量恢复推断_持续观察达标":"业务流量恢复推断_初步")}
            else if(t-issued>60){phase="恢复失败";reason="业务恢复尚未确认"}
            else {phase="恢复验证";reason="业务恢复尚未确认"}
            if(method=="flush" && outcome=="submitted" && na==1 && single==alt && !staleCount && n) {
                phase="冷却保护";reason="DNS和入口一致，业务待核实"
            }
            if(direct!="" || ipv6) {phase="路径保护告警";reason="恢复中出现禁止路径"}
            if(hold || path=="off") phase="人工维护或观察"
            remember("verify",verify);remember("serial",serial)
        }
        if(prev["resolved"]==serial || (serial!="" && verify>=3 && verifiedTime>=settle)) remember("resolved",serial)
        if(!readOK && fault=="none" && !hold && path!="off") reason="套接字归属不可核实"
        if(fault!="none" || phase=="恢复验证" || phase=="快速恢复") interval=2
        else interval=(live || syn || n || path=="missing" || path=="drift"?2:10)
        if(path=="off" || pressure || (silence>=14 && !demand && !syn && fault=="none")) interval=10
        if(!seq && path=="aligned") interval=2
        interval=(interval==10?idleSec:normal)
        if(ut && (ur>0 || outer>0 || uk!=""))interval=normal
        if(fault!="none" && !hold && !pressure && path!="off"){
            burstAt=(stable && prev["burst"]?prev["burst"]:t)
            if(t-burstAt<12)interval=burst
            if(t-burstAt<60)remember("burst",burstAt)
        }
        remember("t",t);remember("devices",devices);remember("core",pid "/" start);remember("gen",gen)
        remember("lan",lanBytes);remember("up",upBytes);remember("down",downBytes);remember("cpu",cpu);remember("idle",idle)
        remember("warm",warm);remember("active",active);remember("window",window);remember("B",B);remember("silence",silence)
        remember("absent",absent);remember("drift",drift);remember("connecting",connecting)
        remember("pcIntent",pcIntent);remember("bad",bad);remember("intent",intent);remember("fault",fault);remember("phase",phase)
        remember("source",source=="unknown" && same?prev["source"]:source)
        remember("rate",fmt(speed));remember("reason",reason)
        if(fault!="none") since=((fault==prev["fault"] || (prev["fault"]=="severe" && bad))?prev["since"]:t)
        remember("since",since)
        if(readOK) remember("valid",t);else remember("valid",prev["valid"])
        summary="uptime=" t " 状态=" phase " 首次=" (since!=""?since:"-") " 故障=" fault " 原因=" reason " 动作=" plan " 时长=" (since!=""?t-since:0) "s"
        flow="入口Mbps=" fmt(speed) " 来源=" source " 基准=" fmt(B>0?B:-1) " 比例=" fmt(ratio) " 主播=" fmt(pcRate) " 终端归属=" (pc!="-"?"指定":(hosts==1?"唯一内网候选":"未知")) " LAN上行估计=" fmt(lan) " WAN上下=" fmt(up) "/" fmt(down)
        tcp="TCP=" n+0 " SYN=" syn+0 " 队列峰值=" maxQ+0 " RTO=" maxR+0 " 重传增长=" retrans+0 " RTT上限ms=" fmt(peakRTT) " 异常窗口=" bad+0
        route="节点代次=" substr(gen,2,17) " 内核=" core " PID=" pid " 期望端口=" port " 实际入口=" (actual?substr(actual,1,240):"?") " 路径=" path " 旧连接=" staleCount+0 " 旧端点=" (staleCount?old:"-") " 禁止路径=" (direct?forbidden:"-") " 其他=" unknown+0 " IPv6线索=" (readOK && (protocols || ipv6)?ipv6+0:"?") " 可读v6表=" protocols+0
        if(reason!=prev["reason"] || phase!=prev["phase"] || fault!=prev["fault"] || plan!="none"){
            logline(summary " 上次Mbps=" prev["rate"] " " flow " " tcp " " route " " chain)
        }
        if(note!=prev["note"] || fault!=prev["fault"])logline(udpLine " 提议=" proposed)
        print summary > (dir "/view.tmp")
        print flow > (dir "/view.tmp")
        print udpLine " 提议=" proposed > (dir "/view.tmp")
        print tcp > (dir "/view.tmp")
        print route > (dir "/view.tmp")
        print "WAN=" wan " 协议=" proto " DHCP租约=" lease " 内存KiB=" mem " CT=" count "/" cap " CPU%=" fmt(load) " 服务=" service " 字节序=" endian > (dir "/view.tmp")
        print "有效采样=" (readOK?t:prev["valid"]) " 判定=" t " DNS地址数=" na+0 " 对照确认=" confirms " 探测=" (probe?probe:"?") " 代理探测=" (proxy?proxy:"?") " " chain > (dir "/view.tmp")
        print interval,fault,plan,t,gen,pid,start,B+0,target > (dir "/decision.tmp")
    }' "$@"
}
