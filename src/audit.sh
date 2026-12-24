# 仅由安装器和手动诊断调用。扫描只输出路径和分类，不显示脚本内容。
audit_rules() {
    awk -v sq="'" '
        function action(v) {return v=="start" || v=="stop" || v=="restart" || v=="reload"}
        function service_name(v) {return v=="passwall" || v=="passwall2" || v=="dnsmasq" || v=="smartdns" || v=="unbound"}
        function check(    i,j,cmd,path,n,dns,corecmd,part) {
            for (i=1;i<=NF && ($i=="if" || $i=="then" || $i=="else" || $i=="do" || $i=="!" || $i=="{" || $i=="exec" || $i=="command");i++) {}
            path=$i
            cmd=path
            sub(/^.*\//,"",cmd)
            n=i+1
            if (cmd=="service" && service_name($(i+1)) && action($(i+2))) {
                if (index($(i+1),"passwall")==1) net=1; else dnsaction=1
            }
            if ((index(path,"/etc/init.d/")==1 && service_name(cmd) || path=="/usr/share/passwall/app.sh") && action($n)) {
                if (index(cmd,"passwall")==1 || cmd=="app.sh") net=1; else dnsaction=1
            }
            if (cmd=="unbound-control" && index($n,"flush")==1) dnsaction=1
            if (cmd=="uci") {
                if ($n=="-q") n++
                if (($n=="set" || $n=="delete" || $n=="commit") && ($(n+1)=="passwall" || index($(n+1),"passwall.")==1)) net=1
            }
            if (cmd=="conntrack" || cmd=="ss") {
                for (j=n;j<=NF;j++) {
                    if (cmd=="conntrack" && ($j=="-D" || $j=="-F" || $j=="--delete" || $j=="--flush")) net=1
                    if (cmd=="ss" && ($j=="-K" || $j=="--kill")) net=1
                }
            }
            if (cmd=="kill" || cmd=="killall" || cmd=="pkill") {
                for (j=n;j<=NF;j++) {
                    if ($j=="dnsmasq" || $j=="smartdns") dns=1
                    if ($j=="xray" || $j=="sing-box") corecmd=1
                }
                if (dns && (cmd!="kill" || $n=="-HUP" || $n=="-1")) dnsaction=1
                if (corecmd && cmd!="kill") kernel=1
            }
            if ((cmd=="opkg" && ($n=="install" || $n=="upgrade") || cmd=="apk" && ($n=="add" || $n=="upgrade"))) {
                for (j=n+1;j<=NF;j++) if ($j=="xray" || $j=="xray-core" || $j=="sing-box") kernel=1
            }
            for (j=n;j<NF;j++) if ($j==">" && $(j+1)=="/etc/hosts") net=1
            if ($(NF)=="/etc/hosts" && (cmd=="cp" || cmd=="mv" || cmd=="tee" || cmd=="rm" ||
                (cmd=="sed" && $0 ~ /(^|[ \t])-i([ \t]|$)/))) net=1
            if (cmd=="ip6tables" || cmd=="ip6tables-restore" ||
                (cmd=="mount" && $0 ~ /(^|[ \t])--bind([ \t]|$)/)) policy=1
            if (cmd ~ /^(liveguard|coreguard|feedguard)/) named=1
            if (cmd=="sh" || cmd=="ash" || cmd=="bash" || cmd=="nohup" || cmd=="run-parts" || cmd ~ /^[0-9*]/ || index(cmd,"@")==1) {
                for (j=n;j<=NF;j++) {
                    part=$j
                    sub(/^.*\//,"",part)
                    if (part ~ /^(liveguard|coreguard|feedguard)[A-Za-z0-9_.-]*$/) named=1
                }
            }
        }
        function scan(line,   i,c,q,escaped,cmd) {
            # Ignore command-shaped text inside quotes. Keep simple quoted path arguments.
            for (i=1;i<=length(line);i++) {
                c=substr(line,i,1)
                if (escaped) {cmd=cmd c; escaped=0; continue}
                if (c=="\\" && q!=sq) {escaped=1; continue}
                if (q!="") {if (c==q) q=""; else if (c==" " || c=="\t") cmd=cmd "_"; else cmd=cmd c; continue}
                if (c==sq || c=="\"") {q=c; continue}
                if (c=="#" && (i==1 || substr(line,i-1,1) ~ /[ \t;]/)) break
                if (c==";" || c=="|" || c=="&") {$0=cmd; check(); cmd=""; continue}
                if (c==">") cmd=cmd " > "
                else cmd=cmd c
            }
            $0=cmd; check()
        }
        NR > 512 {exit}
        {scan($0)}
        END {
            if (net) print "网络恢复命令"
            else if (kernel) print "内核升级或重启"
            else if (dnsaction) print "DNS维护命令"
            else if (policy) print "IPv4限制或内核挂载"
            else if (named) print "维护程序引用"
        }'
}

# 状态为残留、启用、运行、定时。标记 B 仅在具备活动证据时阻止安装。
audit_item() {
    local state="$1" visible="$2" file="$3" name feature label=条件 scope=0
    name=$(printf '%s' "$visible" | tr 'A-Z' 'a-z')
    case "$name" in
        *liveguard*) label=LiveGuard; scope=1;;
        *coreguard*) label=CoreGuard; scope=1;;
        *feedguard*|*switch*feed*|*mirror*switch*) label=FeedGuard; scope=1;;
        *dns*auto*|*dns*refresh*|*dns*flush*|*dns*guard*|*host*follow*|*host*sync*|*host*pin*|*tcp*kill*|*tcp*reset*|*tcp*cleanup*)
            label=网络维护; scope=1;;
    esac
    feature=
    if [ -f "$file" ] && [ -r "$file" ]; then
        feature=$(head -c 65536 "$file" 2>/dev/null | audit_rules)
    fi
    case "${file#"$FS"}" in
        /etc/init.d/wizard)
            # Kwrt field sample: only the verified boot link is informational.
            # A running instance, scheduled invocation or changed script still blocks.
            if [ "$state:$feature" = '启用:DNS维护命令' ] && [ ! -L "$file" ] &&
                [ "$visible" = '/etc/rc.d/S99wizard (../init.d/wizard)' ] &&
                [ "$(snapshot_digest < "$file")" = 'sha256:8417f7ff03f157c056d01fed353462612bdc7aa07e754d1b04d3b962deb7817a' ]; then
                printf 'I|%s|%s|Kwrt 配置向导，DNS 重载线索，现场指纹一致\n' "$state" "$visible"
                return
            fi;;
        /etc/init.d/openclash|/etc/init.d/miniupnpd|/usr/share/openclash/*|/usr/sbin/miniupnpd)
            case "$feature" in
                网络恢复命令|内核升级或重启) ;;
                *)
                    [ "$state" = 残留 ] && return 0
                    if [ "$feature" = DNS维护命令 ]; then
                        printf 'I|%s|%s|同机服务，含 DNS 服务维护动作；未证实并行旧守护\n' "$state" "$visible"
                    else
                        printf 'I|%s|%s|同机服务，未识别到针对 LiveGuard 的明确操作\n' "$state" "$visible"
                    fi
                    return 0;;
            esac;;
    esac
    if [ "$scope" = 0 ] && [ -z "$feature" ]; then return 0; fi
    case "$feature:$label" in
        网络恢复命令:*|内核升级或重启:*|DNS维护命令:*|*:LiveGuard|*:网络维护)
            if [ "$state" = 残留 ]; then scope=I; else scope=B; fi;;
        维护程序引用:条件)
            if [ "$state" = 残留 ]; then scope=I; else scope=B; fi;;
        :CoreGuard)
            if [ "$state" = 残留 ]; then scope=I; else scope=B; fi;;
        *) scope=I;;
    esac
    case "$feature:$label" in
        :FeedGuard) feature=软件源维护线索;;
        :*) feature=功能未确认;;
    esac
    printf '%s|%s|%s|%s %s\n' "$scope" "$state" "$(printf '%s' "$visible" | tr -d '|\r\n' | cut -b 1-200)" "$label" "$feature"
}

known_service() {
    [ ! -L "$INIT" ] && grep -Fqx '# LiveGuard owned service' "$INIT" 2>/dev/null &&
        [ ! -L "$FS/usr/sbin/liveguard" ] &&
        grep -Fqx '# LiveGuard owned runtime' "$FS/usr/sbin/liveguard" 2>/dev/null
}

maintenance_audit() {
    local installer_pid="${1:-}" installer_path="${2:-}" p n target shown link own=0 state
    if known_service; then own=1; fi
    for p in "$FS"/etc/init.d/* "$FS"/etc/config/* "$FS"/usr/bin/* "$FS"/usr/sbin/* \
        "$FS"/usr/lib/* "$FS"/usr/share/* "$FS"/root/*; do
        [ -e "$p" ] || [ -L "$p" ] || continue
        [ "$p" != "$installer_path" ] || continue
        shown=${p#"$FS"}
        case "$shown" in
            /etc/init.d/liveguard|/etc/liveguard.conf|/usr/sbin/liveguard)
                [ "$own" = 0 ] || continue;;
        esac
        case "${shown##*/}" in
            [Pp]asswall|[Pp]asswall2|dnsmasq|network|firewall|smartdns) continue;;
        esac
        # 普通系统程序只按名称筛选。自定义服务文件也检查命令内容。
        case "$shown" in
            /etc/init.d/*|/root/*.sh) audit_item 残留 "$shown" "$p";;
            *)
                n=$(printf '%s' "${shown##*/}" | tr 'A-Z' 'a-z')
                case "$n" in *guard*|*dns*refresh*|*dns*flush*|*dns*auto*|*host*follow*|*host*sync*|*host*pin*|*tcp*kill*|*tcp*reset*|*tcp*cleanup*) audit_item 残留 "$shown" "$p";; esac;;
        esac
    done
    for p in "$FS"/etc/rc.d/S*; do
        [ -e "$p" ] || [ -L "$p" ] || continue
        link=$(readlink "$p" 2>/dev/null)
        [ -n "$link" ] || continue
        case "$link" in
            ../init.d/*) target="$FS/etc/init.d/${link##*/}";;
            /*) target="$FS$link";;
            *) target="$p";;
        esac
        case "${target#"$FS"}" in
            /etc/init.d/liveguard) [ "$own" = 0 ] || continue;;
            /etc/init.d/passwall|/etc/init.d/passwall2|/etc/init.d/network|/etc/init.d/firewall|/etc/init.d/dnsmasq|/etc/init.d/smartdns) continue;;
        esac
        audit_item 启用 "${p#"$FS"} (${link})" "$target"
    done
    for p in "$FS/etc/rc.local" "$FS"/etc/hotplug.d/*/* "$FS/etc/crontab" \
        "$FS"/etc/crontabs/* "$FS"/etc/cron.d/* "$FS"/var/spool/cron/crontabs/* "$FS"/var/spool/cron/*; do
        [ -f "$p" ] || continue
        case "${p#"$FS"}" in
            /etc/rc.local|/etc/hotplug.d/*) state=启用;;
            *) state=定时;;
        esac
        audit_item "$state" "${p#"$FS"}" "$p"
        # 绝对路径的自定义脚本可能由普通名称的定时项或事件脚本启动。
        head -c 65536 "$p" 2>/dev/null | awk -v sq="'" '
            /^[ \t]*#/ {next}
            {for(i=1;i<=NF;i++) {
                slash=index($i,"/")
                if (!slash) continue
                s=substr($i,slash); sub(/[;"]+$/,"",s)
                if (substr(s,length(s),1)==sq) s=substr(s,1,length(s)-1)
                safe=s; gsub(/\//,"",safe)
                if (s ~ /^\/(root|tmp|etc|usr\/local)\// && s ~ /[.]sh$/ &&
                    safe !~ /[^a-zA-Z0-9_.-]/ && !seen[s]++ && n++<12) print s
            }}' | while IFS= read -r target; do
            case "$target" in */../*|/usr/share/passwall/*|/usr/share/passwall2/*) continue;; esac
            [ -f "$FS$target" ] || continue
            audit_item "$state" "${p#"$FS"} → $target" "$FS$target"
        done
    done
    audit_running "$installer_pid" "$installer_path" "$own" | audit_process_groups
}

audit_running() {
    local installer_pid="$1" installer_path="$2" own="$3" p n parent target shown
    for p in "$FS"/proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        case "$p" in "$FS/proc/$installer_pid/cmdline"|"$FS/proc/$$/cmdline") continue;; esac
        n=${p%/cmdline}
        parent=$(awk '$1=="PPid:" && $2 ~ /^[0-9]+$/ {print $2; exit}' "$n/status" 2>/dev/null) || parent=
        tr '\000' '\n' 2>/dev/null < "$p" | awk '
            NR==1 {cmd=$0; sub(/^.*\//,"",cmd)}
            NR==2 && cmd=="busybox" {cmd=$0}
            NR>1 && cmd~/^(grep|fgrep|cat|cmp|stat|ls|readlink|sha256sum|wc|cp|head|tail)$/ {exit}
            NR>1 && cmd~/^(sh|ash|bash)$/ && ($0=="-s" || $0=="-c") {exit}
            NR<=4 && /^\// {print}; NR>=4 {exit}' |
        while IFS= read -r target; do
            [ "$target" != "$installer_path" ] || continue
            case "$target" in /usr/sbin/liveguard) [ "$own" = 0 ] || continue;; esac
            case "$target" in */../*|*[!A-Za-z0-9._/-]*) continue;; esac
            case "$target" in */sh|*/ash|*/bash|*/busybox) continue;; esac
            # 扫描脚本和有已知维护特征的二进制名称。
            shown=$(printf '%s' "$target" | tr 'A-Z' 'a-z')
            case "$shown" in
                *.sh|/root/*|/etc/init.d/*|*liveguard*|*coreguard*|*feedguard*|*dns*refresh*|*hosts*sync*|*tcp*reset*) ;;
                *) continue;;
            esac
            case "$target" in /usr/share/passwall/*|/usr/share/passwall2/*|/etc/init.d/passwall|/etc/init.d/passwall2|/etc/init.d/dnsmasq|/etc/init.d/smartdns|/etc/init.d/network|/etc/init.d/firewall) continue;; esac
            case "${shown##*/}" in
                liveguard*)
                    printf 'P|%s|%s|%s\n' "${n##*/}" "${parent:-?}" "$target";;
                *) audit_item 运行 "$target (PID ${n##*/})" "$FS$target";;
            esac
        done
    done
}
audit_process_groups() {
    awk -F'[|]' '
        $1!="P" {print; next}
        !($2 in parents) {parents[$2]=$3; scripts[$2]=$4; order[++n]=$2}
        END {
            roots=linked=unknown=0
            for(i=1;i<=n;i++) {
                pid=order[i]; pp=parents[pid]
                relation="独立候选根"
                if(pp=="?" || pp==pid) {relation="亲缘无法确认"; unknown++}
                else if(pp in parents) {relation="匹配父进程的子进程"; linked++}
                else roots++
                printf "B|运行|%s (PID %s，PPID %s)|历史 LiveGuard，%s\n", scripts[pid],pid,pp,relation
            }
            if(n>0) {
                printf "I|进程组|历史 LiveGuard|%d 个相关 PID，%d 个候选根，%d 个直接子进程，%d 个亲缘未确认。", n,roots,linked,unknown
                if(roots>1) printf "存在多个候选进程树，重复守护需核对。"
                print ""
            }
        }'
}

audit_print() {
    if [ -z "$1" ]; then
        printf '%s\n' '历史脚本 在本次检查范围内未发现。'
    else
        printf '%s\n' "$1" | awk -F'[|]' '{
            printf "历史脚本 [%s] %s｜%s%s\n",$2,$3,$4,($1=="B"?"｜可能并行修改网络":"")
        }'
    fi
}

audit_blocked() { printf '%s\n' "$1" | grep -q '^B|'; }

free_kib() { df -Pk "$1" 2>/dev/null | awk 'NR>1 && $4 ~ /^[0-9]+$/ {last=$4} END {print last}'; }

firewall_read() {
    have timeout || return 0
    local kind rc
    for kind in nft iptables; do
        case "$kind" in
            nft) have nft || continue
                timeout 4 nft -s list ruleset 2>/dev/null; rc=$?;;
            iptables) have iptables-save || continue
                timeout 4 iptables-save 2>/dev/null; rc=$?
                if have ip6tables-save; then
                    printf '%s\n' 'LGFW v6'
                    timeout 4 ip6tables-save 2>/dev/null || printf '%s\n' 'LGFW IPv6表不可查询'
                else
                    printf '%s\n' 'LGFW IPv6表工具不可用'
                fi;;
        esac
        if [ "$rc" = 0 ]; then printf 'LGFW backend %s\n' "$kind"; return; fi
        printf 'LGFW %s读取失败\n' "$kind"
    done
}
firewall_audit() {
    firewall_evidence=$(
        firewall_read | awk '
            /^LGFW backend / {backend=$3; next}
            /^LGFW v6$/ {v6=1; next}
            /^table ip6 / {v6table=1}
            /^LGFW / {limitation=$0; sub(/^LGFW /,"",limitation); next}
            /^[ \t]*#/ {next}
            {
                v=tolower($0)
                if(v~/(liveguard|coreguard|feedguard|ipv4[_-]?only)/) maintenance++
                if((v6 || v6table || v~/(ip6|ipv6)/) && v~/(drop|reject)/) limit++
                if(v~/elements[ \t]*=/) {skip=($0 !~ /}/); next}
                if(skip) {if($0 ~ /}/) skip=0; next}
                gsub(/counter packets [0-9]+ bytes [0-9]+/,"counter")
                gsub(/\[[0-9]+:[0-9]+\]/,"[0:0]")
                if ((v6 || v6table || v~/(ipv4[_-]?only|ip6|ipv6|liveguard|coreguard)/) && count<512) {lines[++count]=$0}
                if ($0=="}") v6table=0
            }
            END {
                print (backend==""?"未确认":backend)
                print "维护标签 " maintenance+0 " 条，IPv6 限制线索 " limit+0 " 条" (limitation==""?"":"｜"limitation)
                if (backend!="") for(i=1;i<=count;i++) print lines[i]
            }' | {
            IFS= read -r fw && IFS= read -r notes || exit 1
            printf '%s\n%s\n' "$fw" "$notes"
            snapshot_digest
        }
    ) || { firewall_summary=无法生成防火墙指纹; return 1; }
    firewall_summary=$(printf '%s\n' "$firewall_evidence" | sed -n '1,2p' | tr '\n' ' ')
}
audit_mounts() {
    [ -r "$FS/proc/self/mountinfo" ] || return 0
    awk -v corepath="${core_path:-}" '$5==corepath || $5 ~ /(xray|sing[-_]?box|\/passwall\/bin)([\/.-]|$)/ {print $4, $5}' "$FS/proc/self/mountinfo"
}

audit_host_count() {
    [ -r "$FS/etc/hosts" ] || return
    awk '{
        sub(/#.*/,"")
        if($1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || $1 ~ /^127\./) next
        for(i=2;i<=NF;i++) if($i ~ /\./ && $i !~ /\.(lan|local)\.?$/) {n++; break}
    } END {print n+0}' "$FS/etc/hosts"
}
