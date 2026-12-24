# 只读采样。路径前缀仅供独立加载本文件的测试夹具设置。
have() { command -v "$1" >/dev/null 2>&1; }

# The shell timer owns only its own direct child. Never signal by command name.
LG_TIMER=system
if ! have timeout; then
    LG_TIMER=internal
    timeout() (
        if [ "$1" = -s ];then [ "$2" = KILL ] || exit 125;shift 2;fi
        case "$1" in ''|0|*[!0-9]*) exit 125;;esac
        n=$1;shift
        "$@" <&7 7<&- &
        p=$!
        born=$(FS= stat_start "$p") || born=
        if [ -z "$born" ];then wait "$p";exit $?;fi
        (
            trap 'kill "$t" 2>/dev/null;wait "$t" 2>/dev/null;exit' TERM
            sleep "$n" &
            t=$!
            wait "$t"
            [ "$(FS= stat_start "$p")" = "$born" ] && kill -KILL "$p"
        ) 7<&- 8>&- 9>&- </dev/null >/dev/null 2>&1 &
        w=$!
        trap '[ "$(FS= stat_start "$p")" = "$born" ] && kill -KILL "$p" 2>/dev/null;kill "$w" 2>/dev/null;exit 125' TERM INT HUP
        rc=0
        wait "$p" || rc=$?
        kill "$w" 2>/dev/null || :
        wait "$w" 2>/dev/null || :
        exit "$rc"
    ) 7<&0
fi

directory_error() {
    printf '临时目录归属校验失败｜路径 %s｜实际 %s｜预期 %s｜原因 %s\n' \
        "$1" "$2" "$3" "$4" >&2
}

# 某些 BusyBox 构建不支持 stat 的 -c 格式。备选读法仍须核对数字 UID 和权限位。
directory_metadata() {
    local path="$1" reported uid mode listing status
    if reported=$(stat -c '%u:%a' "$path" 2>&1); then
        uid=${reported%%:*} mode=${reported#*:}
        case "$mode" in 0???) mode=${mode#0};; esac
        case "$uid" in ''|*[!0-9]*) ;; *)
            case "$mode" in
                [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
                    printf '%s:%s\n' "$uid" "$mode"
                    return 0;;
            esac;;
        esac
        reported="格式无法解析 ${reported:-<空>}"
    else
        status=$?
        reported="退出码 $status ${reported:-<无输出>}"
    fi
    if listing=$(ls -ldn "$path" 2>&1); then
        if printf '%s\n' "$listing" | awk '
            NR==1 && $1 ~ /^d[r-][w-][x-][r-][w-][x-][r-][w-][x-]$/ &&
                $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
                uid=$3
                for (i=2; i<=8; i+=3)
                    mode=mode (4*(substr($1,i,1)=="r")+2*(substr($1,i+1,1)=="w")+(substr($1,i+2,1)=="x"))
            }
            END {if (NR!=1 || mode=="") exit 1; print uid ":" mode}'; then
            return 0
        fi
        listing="格式无法解析 ${listing:-<空>}"
    else
        status=$?
        listing="退出码 $status ${listing:-<无输出>}"
    fi
    printf 'stat -c %s，ls -ldn %s\n' "$(printf '%s' "$reported" | clean)" "$(printf '%s' "$listing" | clean)"
    return 1
}

check_directory() {
    local path="$1" policy="$2" expected='普通目录，UID=0，权限=0700' actual
    if [ "$policy" = legacy ]; then expected='普通目录，UID=0，组和其他用户不可写'; fi
    if [ -L "$path" ]; then
        directory_error "$path" '符号链接' "$expected" '拒绝跟随链接'
    elif [ ! -d "$path" ]; then
        directory_error "$path" '路径不存在或不是目录' "$expected" '路径类型不符'
    elif actual=$(directory_metadata "$path"); then
        case "$policy:$actual" in
            private:0:700|legacy:0:[0-7][0145][0145]) return 0;;
        esac
        directory_error "$path" "UID=${actual%:*}，权限=${actual#*:}" "$expected" '所有者或权限不符'
    else
        directory_error "$path" "$actual" "$expected" '无法读取可信的所有者及权限'
    fi
    return 1
}

private_directory() {
    local path="$1" error
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        if ! error=$( (umask 077; mkdir "$path") 2>&1) && [ ! -e "$path" ] && [ ! -L "$path" ]; then
            directory_error "$path" "${error:-mkdir 无输出}" '普通目录，UID=0，权限=0700' 'mkdir 创建失败'
            return 1
        fi
    fi
    check_directory "$path" private
}

snapshot_digest() {
    local result digest
    if have sha256sum; then
        result=$(sha256sum 2>/dev/null) || return 1
        digest=${result%% *}
        case "$digest" in ''|*[!0-9a-fA-F]*) return 1;; esac
        [ "${#digest}" -eq 64 ] || return 1
        printf 'sha256:%s\n' "$digest"
    elif have cksum; then
        result=$(cksum 2>/dev/null) || return 1
        set -- $result
        [ "$#" -eq 2 ] || return 1
        case "$1:$2" in :*|*:|*[!0-9:]*) return 1;; esac
        printf 'cksum:%s:%s\n' "$1" "$2"
    else
        return 1
    fi
}
uci_get() { uci -q get "$1" 2>/dev/null; }
json() { jsonfilter -i "$1" -e "$2" 2>/dev/null; }
clock_s() { local t rest; read -r t rest 2>/dev/null < "$FS/proc/uptime" && printf '%s\n' "${t%%.*}"; }
socket_byte_order() {
    local marker
    marker=$(printf '\001\000' | od -An -tu2 2>/dev/null | awk 'NR==1 {print $1}')
    case "$marker" in 1) printf '%s\n' little; return;; 256) printf '%s\n' big; return;; esac
    # Some BusyBox builds omit od or its two-byte format. EI_DATA in a native ELF
    # executable gives byte order without a numeric-format-dependent applet.
    case "$(uname -m 2>/dev/null)" in
        aarch64|arm64|armv*l|x86_64|i?86|riscv64) echo little; return;;
        aarch64_be|armv*b|s390x) echo big; return;;
    esac
    marker=$(dd if="$FS/proc/self/exe" bs=1 count=6 2>/dev/null) || return
    case "$marker" in
        "$(printf '\177ELF')"?"$(printf '\001')") echo little;;
        "$(printf '\177ELF')"?"$(printf '\002')") echo big;;
    esac
}
empty_service() {
    case "$(printf '%s' "$1" | tr -d '\040\011\015\012')" in
        '{}'|'{"liveguard":{}}'|'{"liveguard":{"instances":{}}}') return 0;;
    esac
    return 1
}
stat_start() {
    local line
    IFS= read -r line 2>/dev/null < "$FS/proc/$1/stat" || return 1
    set -- ${line##*) }
    [ "$#" -ge 20 ] && printf '%s\n' "${20}"
}
clean() { LC_ALL=C tr -d '\000-\037\177' | cut -b 1-120; }

is_ip() {
    printf '%s\n' "$1" | awk -F. '
        NF != 4 {exit 1}
        {for (i=1; i<=4; i++) if ($i !~ /^(0|[1-9][0-9]*)$/ || length($i)>3 || $i>255) exit 1}
        END {if (!NR) exit 1}'
}
valid_host() {
    case "$1" in ''|*[!a-z0-9.-]*) return 1;; esac
    is_ip "$1" && return 0
    printf '%s\n' "$1" | awk -F. '
        length>253 || $0 ~ /^[0-9.]+$/ {exit 1}
        {for(i=1;i<=NF;i++) if (length($i)<1 || length($i)>63 || $i !~ /^[a-z0-9]/ || $i !~ /[a-z0-9]$/) exit 1}'
}
host_normal() { printf '%s\n' "${1%.}" | LC_ALL=C tr 'A-Z' 'a-z'; }
valid_port() {
    case "$1" in ''|*[!0-9]*|0*) return 1;; esac
    [ "${#1}" -le 5 ] && [ "$1" -le 65535 ]
}
has_word() {
    case " $1 " in *" $2 "*) return 0;; *) return 1;; esac
}
words() { awk '!seen[$0]++ && NF {printf "%s%s", sep, $0; sep=" "}' ; }

source_profile() {
    local app="$FS/usr/share/passwall/app.sh" utils="$FS/usr/share/passwall/utils.sh" root
    profile=unknown
    passwall_tmp=/tmp/etc/passwall
    [ -r "$app" ] && [ -r "$utils" ] || return
    root=$(sed -n 's/^TMP_PATH=//p' "$utils")
    case "$root" in
        '/tmp/etc/${CONFIG}') root=/tmp/etc/passwall;;
        /tmp/*/passwall|/tmp/passwall)
            case "$root" in *[!A-Za-z0-9_./-]*|*/../*|*/./*|*//*) return;; esac;;
        *) return;;
    esac
    passwall_tmp=$root
    if grep -Fq 'config_n_get @global[0] node' "$app" &&
       grep -Fq 'set_cache_var "ACL_GLOBAL_node"' "$app" &&
       grep -Fq '/global.json' "$app"; then
        profile=global
    elif grep -Fq 'config_n_get @global[0] tcp_node' "$app" ||
         grep -Fq 'config_t_get global tcp_node' "$app"; then
        profile=legacy
    fi
}

load_node() {
    local idx
    enabled=$(uci_get 'passwall.@global[0].enabled')
    desired= run_node= entry= port= remark= complex= dns_mode= dns_shunt=
    case "$profile" in
        global) idx=node;;
        legacy) idx=tcp_node; complex=旧版运行映射仅诊断;;
        *) return;;
    esac
    desired=$(uci_get "passwall.@global[0].$idx")
    case "$desired" in ''|*[!A-Za-z0-9_]*) desired=; return;; esac
    if [ "$profile" = global ] && [ -r "$FS${passwall_tmp:-/tmp/etc/passwall}/var" ]; then
        run_node=$(awk -v q="'" '
            /^ACL_GLOBAL_node=/ {
                if (++n>1) {v=""; next}
                v=substr($0,index($0,"=")+1)
                if (substr(v,1,1)==q && substr(v,length(v),1)==q) v=substr(v,2,length(v)-2)
                if (v !~ /^[A-Za-z0-9_]+$/) v=""
            }
            END {if (n==1) print v}' "$FS${passwall_tmp:-/tmp/etc/passwall}/var")
    fi
    [ "$(uci_get "passwall.$desired")" = nodes ] || { complex=套接字或虚拟节点; return; }
    entry=$(host_normal "$(uci_get "passwall.$desired.address")")
    port=$(uci_get "passwall.$desired.port")
    remark=$(uci_get "passwall.$desired.remarks" | clean)
    dns_mode=$(uci_get 'passwall.@global[0].dns_mode')
    dns_shunt=$(uci_get 'passwall.@global[0].dns_shunt')
    for idx in dns_mode dns_shunt; do
        case "$idx" in dns_mode) valid_token "$dns_mode" || dns_mode=;; dns_shunt) valid_token "$dns_shunt" || dns_shunt=;; esac
    done
    case "$(uci_get "passwall.$desired.protocol")" in
        _*) complex=分流或聚合节点;;
    esac
    if [ "$(uci_get 'passwall.@global[0].acl_enable')" = 1 ] ||
       [ "$(uci_get 'passwall.@global_haproxy[0].balancing_enable')" = 1 ] ||
       uci -q show passwall 2>/dev/null |
           awk -F= -v q="'" '$2=="auto_switch" || (NF==2 && $1 ~ /[.]enable_autoswitch$/ && $2==q "1" q) {f=1} END {exit !f}'; then
        complex=启用了客户端分流、自动切换、负载均衡或代理链
    fi
    valid_host "$entry" || entry=
    valid_port "$port" || port=
}
valid_token() { case "$1" in ''|*[!A-Za-z0-9_.-]*) return 1;; esac; }

# 仅取进程实际加载的单个 JSON，不把磁盘中的其他生成配置视为正在生效。
proc_config() {
    tr '\000' '\n' 2>/dev/null < "$FS/proc/$1/cmdline" | awk '
        take {
            if ($0 !~ /^\//) bad=1
            f=$0; n++; take=0; next
        }
        /^(-c|-config|--config|-C)$/ {take=1; next}
        /^(-confdir|--confdir|-d|-D|--directory)$/ {bad=1; next}
        /^(-c|-config|--config)=\// {sub(/^[^=]*=/,""); f=$0; n++; next}
        END {if (n==1 && !bad && !take) print f}'
}
processes() {
    local dir bin pid path rank best=0 start
    core= core_pid= core_start= core_path= core_config= cores= dns_seen= dns_candidates= passwall_pids=
    for dir in "$FS"/proc/[0-9]*; do
        [ -d "$dir" ] || continue
        pid=${dir##*/}
        IFS= read -r bin 2>/dev/null < "$dir/comm" || continue
        case "$bin" in
            xray|sing-box|dnsmasq*|chinadns-ng|smartdns|dns2socks|mosdns|unbound|AdGuardHome|https-dns-proxy)
                path=$(readlink "$dir/exe" 2>/dev/null) || continue
                [ -n "$path" ] || continue;;
            *) continue;;
        esac
        case "$bin:${path##*/}" in
            xray:xray|sing-box:sing-box)
                local config
                config=$(proc_config "$pid")
                case "$config" in "${passwall_tmp:-/tmp/etc/passwall}"/*.json) ;; *) continue;; esac
                case "$config" in *[!A-Za-z0-9_./-]*|*/../*) continue;; esac
                passwall_pids="$passwall_pids $pid"
                cores="$cores $bin"
                case "$config" in
                    "${passwall_tmp:-/tmp/etc/passwall}"/acl/default/global.json) rank=3;;
                    "${passwall_tmp:-/tmp/etc/passwall}"/acl/default/TCP*.json) rank=2;;
                    *) rank=1;;
                esac
                if [ "$rank" -gt "$best" ]; then
                    best=$rank
                    core=$bin core_pid=$pid core_path=$path core_config=$config
                elif [ "$rank" = "$best" ]; then
                    core= core_pid= core_path= core_config=
                fi
                case "$config" in */DNS.json|*/DNS_*.json) dns_seen="$dns_seen $bin-DNS";; esac
                ;;
            dnsmasq*:dnsmasq)
                dns_seen="$dns_seen dnsmasq"
                start=$(stat_start "$pid")
                [ -n "$start" ] && dns_candidates="$dns_candidates $pid:$start";;
            *)
                case "$path:$bin" in *"/$bin:$bin") dns_seen="$dns_seen $bin";; esac;;
        esac
    done
    dns_seen=$(printf '%s\n' "$dns_seen" | tr ' ' '\n' | words)
    cores=$(printf '%s\n' "$cores" | tr ' ' '\n' | words)
    if [ -n "$core_pid" ]; then core_start=$(stat_start "$core_pid"); fi
    main_runtime=0
    if [ "$best" = 3 ] && [ -n "$core_start" ]; then main_runtime=1; fi
}

xray_endpoint() {
    local f="$1" kind="$2" group="$3"
    address=$(json "$f" "$kind.settings.address")
    rp=$(json "$f" "$kind.settings.port")
    if [ -n "$(json "$f" "$kind.settings.$group[0]")" ]; then
        if [ -n "$address$rp" ] || [ -n "$(json "$f" "$kind.settings.$group[1]")" ]; then
            return 1
        fi
        address=$(json "$f" "$kind.settings.$group[0].address")
        rp=$(json "$f" "$kind.settings.$group[0].port")
    fi
    return 0
}
runtime_config() {
    local f i=0 kind list proto address rp field detour= direct_tags= tag
    run_host= run_port= run_routes= run_dns= runtime_complex= run_tcp=0 run_tag=
    [ -n "$core_config" ] || return
    f="$FS$core_config"
    [ -r "$f" ] && have jsonfilter || return
    # 大型自定义生成配置留给实机诊断，避免拖慢轮询和占用内存。
    [ "$(wc -c < "$f")" -le 131072 ] || { runtime_complex=运行配置过大; return; }
    case "$core" in
        xray) field=protocol; run_routes=$(json "$f" '@.routing.rules[*].outboundTag' | words);;
        sing-box) field=type; run_routes=$(json "$f" '@.route.rules[*].outbound' | words);;
        *) return;;
    esac
    # 规则目标可能是用户自定义字符串，不写入日志。
    [ -z "$run_routes" ] || run_routes=有路由规则
    [ -z "$(json "$f" '@.dns.servers[*]')" ] || run_dns=配置含内核DNS
    list=$(json "$f" "@.outbounds[*].$field")
    [ -n "$list" ] || return
    while IFS= read -r proto; do
        kind="@.outbounds[$i]"
        i=$((i + 1))
        if [ "$(json "$f" "$kind.$field")" != "$proto" ]; then
            runtime_complex=运行配置出站结构不完整
            break
        fi
        case "$core:$proto" in
            sing-box:direct)
                # A terminal direct dialer is not an extra proxy server. Destination
                # overrides, another detour and a separate namespace are ambiguous.
                tag=$(json "$f" "$kind.tag")
                if valid_token "$tag" &&
                   [ -z "$(json "$f" "$kind.detour")$(json "$f" "$kind.override_address")$(json "$f" "$kind.netns")" ]; then
                    case "$(json "$f" "$kind.override_port")" in
                        ''|0) direct_tags="$direct_tags $tag";;
                    esac
                fi
                continue;;
            xray:freedom|xray:blackhole|xray:dns|sing-box:block|sing-box:dns) continue;;
            xray:vless|xray:vmess)
                xray_endpoint "$f" "$kind" vnext || { runtime_complex=多个或混合服务器配置; continue; };;
            xray:trojan|xray:shadowsocks|xray:socks|xray:http)
                xray_endpoint "$f" "$kind" servers || { runtime_complex=多个或混合服务器配置; continue; };;
            sing-box:vless|sing-box:vmess|sing-box:trojan|sing-box:shadowsocks|sing-box:socks|sing-box:http|sing-box:hysteria|sing-box:hysteria2|sing-box:tuic|sing-box:anytls)
                address=$(json "$f" "$kind.server")
                rp=$(json "$f" "$kind.server_port");;
            *) runtime_complex=链式、选择器或未知出站; continue;;
        esac
        detour=$(json "$f" "$kind.detour")
        if [ -n "$run_host" ] ||
           [ -n "$(json "$f" "$kind.proxySettings.tag")$(json "$f" "$kind.streamSettings.sockopt.dialerProxy")" ]; then
            runtime_complex=多个代理出站或代理链
        fi
        address=$(host_normal "$address")
        if valid_host "$address" && valid_port "$rp"; then
            run_host=$address run_port=$rp run_tag=$(json "$f" "$kind.tag")
            # 仅识别已知 TCP 出站传输；UDP/QUIC、未知传输仍只诊断。
            case "$core:$proto" in
                xray:*)
                    case "$(json "$f" "$kind.streamSettings.network")" in
                        ''|tcp|raw|ws|grpc|httpupgrade|http|h2|xhttp|splithttp) run_tcp=1;;
                    esac;;
                sing-box:hysteria|sing-box:hysteria2|sing-box:tuic) ;;
                sing-box:*)
                    case "$(json "$f" "$kind.transport.type")" in
                        ''|ws|grpc|http|httpupgrade) run_tcp=1;;
                    esac;;
            esac
        else
            runtime_complex=运行服务器地址不唯一或不可识别
        fi
    done <<END_PROTOCOLS
$list
END_PROTOCOLS
    if [ -n "$detour" ] &&
       { [ "$core" != sing-box ] || ! valid_token "$detour" || ! has_word "$direct_tags" "$detour" ||
         ! json "$f" '@.outbounds[*].tag' | awk -v t="$detour" '$0==t {n++} END{exit n!=1}'; }; then
        runtime_complex=多个代理出站或代理链
    fi
    [ -z "$(json "$f" "@.outbounds[$i]")" ] || runtime_complex=运行配置出站结构不完整
    [ -z "$(json "$f" '@.routing.balancers[*].tag')" ] || runtime_complex=均衡出站
    [ -z "$runtime_complex" ] || { run_host=; run_port=; }
}

runtime_sample() {
    local current=
    if [ -n "$core_config" ] && [ -r "$FS$core_config" ]; then
        current=$(stat -c '%i:%Y:%Z:%s' "$FS$core_config" 2>/dev/null)
    fi
    current="$core_pid/$core_start/$core_config/$current"
    if [ "$1" != monitor ] || [ "$current" != "${runtime_cache_key:-}" ] ||
       [ "$((now - ${runtime_checked_at:-0}))" -ge 30 ]; then
        runtime_config
        runtime_cache_key=$current
        runtime_checked_at=$now
    fi
}

parse_inodes() {
    awk 'NF==1 || (NF>=2 && $(NF-1)=="->") {
        v=$NF; gsub(/^["\047]|["\047]$/,"",v)
        if (index(v,"socket:[")!=1 || substr(v,length(v),1)!="]") next
        v=substr(v,9,length(v)-9)
        if (v !~ /^[0-9]+$/ || seen[v]++) next
        if (++k>512) exit 1
        printf "%s%s",sep,v; sep=" "
    }'
}
owned_inodes() {
    local dir="$FS/proc/$1/fd" ids f links
    [ -d "$dir" ] || return 1
    ids=
    if links=$(LC_ALL=C ls -ln "$dir" 2>/dev/null); then
        ids=$(printf '%s\n' "$links" | parse_inodes) || return 1
    fi
    if [ -z "$ids" ]; then
        # The readlink fallback is bounded and only used if the bulk listing
        # failed to report any socket, including older BusyBox ls variants.
        set -- "$dir"/*
        [ "$#" -le 1024 ] || return 1
        links=$(for f do
            [ -L "$f" ] || continue
            readlink "$f" 2>/dev/null || { [ ! -L "$f" ] || exit 1; }
        done) || return 1
        ids=$(printf '%s\n' "$links" | parse_inodes) || return 1
    fi
    printf '%s' "$ids"
}

remote_tcp() {
    local ids file rows mode="${1:-remote}"
    [ -n "$core_pid" ] && [ -n "$core_start" ] && [ -n "$socket_order" ] || return
    [ "$(stat_start "$core_pid")" = "$core_start" ] || return
    ids=$(owned_inodes "$core_pid") || return
    file="$FS/proc/$core_pid/net/tcp"
    [ -r "$file" ] && [ -n "$ids" ] || return
    set -- "$file"
    if [ -e "${file}6" ]; then
        [ -r "${file}6" ] || return 1
        set -- "$@" "${file}6"
    fi
    if [ "$mode" = stream ] && [ -r "$FS/proc/$core_pid/net/udp" ]; then set -- "$@" "$FS/proc/$core_pid/net/udp"; fi
    if [ "$mode" = stream ] && [ -r "$FS/proc/$core_pid/net/udp6" ]; then
        set -- "$@" "$FS/proc/$core_pid/net/udp6"
    fi
    rows=$(awk -v ids="$ids" -v order="$socket_order" -v mode="$mode" '
        function h(s,   i,n) {n=0; for(i=1;i<=length(s);i++) n=n*16+index("0123456789ABCDEF",toupper(substr(s,i,1)))-1; return n}
        function ip(s) {
            s=toupper(s)
            if(length(s)==32 && substr(s,1,24)==prefix) s=substr(s,25)
            if(length(s)!=8 || s !~ /^[0-9A-F]+$/) return ""
            if (order=="big") return h(substr(s,1,2))"."h(substr(s,3,2))"."h(substr(s,5,2))"."h(substr(s,7,2))
            return h(substr(s,7,2))"."h(substr(s,5,2))"."h(substr(s,3,2))"."h(substr(s,1,2))
        }
        BEGIN {
            prefix=(order=="big"?"00000000000000000000FFFF":"0000000000000000FFFF0000")
            n=split(ids,a," "); for(i=1;i<=n;i++) owned[a[i]]=1
        }
        mode=="stream" && $10 in owned && ($4=="01" || $4=="02") {
            split($3,r,":")
            if(length(r[1])==32 && ip(r[1])=="" && r[1] !~ /^0+$/ &&
               r[1]!=(order=="big"?"00000000000000000000000000000001":"00000000000000000000000001000000")) leak++
            if(FILENAME ~ /udp6?$/){
                split($2,l,":")
                if(ip(l[1])!="" && ip(r[1])!="" && ++u<=128)print "G",ip(l[1]) ":" h(l[2]),ip(r[1]) ":" h(r[2])
                next
            }
            if($4=="02" && ip(r[1])!="") print "Y",ip(r[1]) ":" h(r[2]),h($7)
        }
        $4=="0A" && $10 in owned {
            split($2,l,":"); listening[l[2]]=1
            addr=ip(l[1]); endpoint=addr ":" h(l[2])
            if(mode=="listen" && addr!="" && !seen[endpoint]++ && ++listeners<=32) print endpoint
        }
        mode!="listen" && $4=="01" && $10 in owned {
            split($2,l,":"); split($3,r,":"); src=ip(l[1]); dst=ip(r[1])
            if(src=="" || dst=="" || length(l[1])!=length(r[1])) next
            if(mode=="mapped" && length(l[1])!=32) next
            if(++k>256) exit
            lines[k]=src ":" l[2] " " dst ":" r[2] " " $10 " " $5 " " $6 " " $7
        }
        END {
            if (k>256) exit 1
            if(mode=="stream" && leak) print "V",leak
            for(i=1;i<=k;i++) {
                split(lines[i],t," "); split(t[1],l,":"); split(t[2],r,":")
                p=h(r[2]); dest=r[1]
                if (mode=="stream" && l[2] in listening) {
                    print "L",dest ":" p,t[3],l[1] ":" h(l[2])
                    continue
                }
                if (mode=="client" && l[2] in listening) print dest ":" p, t[3], l[1] ":" h(l[2])
                else if (mode!="client" && !(l[2] in listening) && p!=53 && p!=853 && dest !~ /^127\./ && dest!="0.0.0.0")
                    if(mode=="detail" || mode=="stream") {
                        split(t[4],q,":"); split(t[5],timer,":")
                        if(q[1] ~ /^[0-9A-Fa-f]+$/ && timer[1] ~ /^[0-9A-Fa-f]+$/ && t[6] ~ /^[0-9A-Fa-f]+$/)
                            print (mode=="stream"?"T ":"") dest ":" p, t[3], l[1] ":" h(l[2]), h(q[1]), h(timer[1]), h(t[6])
                    } else print dest ":" p, t[3], l[1] ":" h(l[2])
            }
        }' "$@" 2>/dev/null) || return
    [ "$(stat_start "$core_pid")" = "$core_start" ] && printf '%s\n' "$rows"
}

nameserver_v4() {
    local ip
    [ -r "$FS/etc/resolv.conf" ] || return
    while read -r label ip rest; do
        [ "$label" = nameserver ] || continue
        if is_ip "$ip"; then printf '%s\n' "$ip"; fi
    done < "$FS/etc/resolv.conf"
}

query_a() {
    local host="$1" server="$2" answer
    have timeout && have nslookup && is_ip "$server" && valid_host "$host" || return 1
    answer=$(timeout 3 nslookup -type=A "$host." "$server" 2>/dev/null) || return 1
    printf '%s\n' "$answer" | awk '
        /^Name:[ \t]*/ {answer=1; next}
        answer && /^Address([ \t]+[0-9]+)?:[ \t]*/ {
            sub(/^Address([ \t]+[0-9]+)?:[ \t]*/, "")
            n=split($1,a,"."); ok=(n==4)
            for(i=1;i<=n;i++) if (a[i]!~/^[0-9]+$/ || length(a[i])>3 || a[i]>255) ok=0
            if(ok && !seen[$1]++ && ++k<=32) print $1
        }' | words
}

dnsmasq_targets() {
    local cand pid start ids nshex net target= inode
    case "$resolver" in 127.*) ;; *) return;; esac
    [ -n "$socket_order" ] || return
    net=$(readlink "$FS/proc/self/ns/net" 2>/dev/null) || return
    nshex=$(printf '%s\n' "$resolver" | awk -F. -v order="$socket_order" '{
        if (order=="big") printf "%02X%02X%02X%02X",$1,$2,$3,$4
        else printf "%02X%02X%02X%02X",$4,$3,$2,$1
    }')
    # 先选择本命名空间的实际监听 inode，存在多归属时保留只读。
    inode=$(awk -v addr="$nshex:0035" '
        $3=="00000000:0000" && $10 ~ /^[1-9][0-9]*$/ {
            if ($2==addr) {exact=$10; n++}
            else if ($2=="00000000:0035") {wild=$10; m++}
        }
        END {if (n==1) print exact; else if (n==0 && m==1) print wild}
        ' "$FS/proc/self/net/udp" 2>/dev/null) || return
    [ -n "$inode" ] || return
    for cand in $dns_candidates; do
        pid=${cand%:*} start=${cand#*:}
        [ "$(stat_start "$pid")" = "$start" ] &&
            [ "$(readlink "$FS/proc/$pid/ns/net" 2>/dev/null)" = "$net" ] || continue
        ids=$(owned_inodes "$pid") || continue
        has_word "$ids" "$inode" || continue
        [ -z "$target" ] || return
        target=$cand
    done
    [ -n "$target" ] && printf '%s\n' "$target"
}

dnsmasq_static() {
    local conf d p
    for conf in "$FS"/var/etc/dnsmasq.conf.* "$FS"/tmp/etc/passwall/acl/default/dnsmasq.conf; do
        [ -f "$conf" ] && [ -r "$conf" ] || continue
        printf '%s\n' "$conf"
        awk -F= '/^conf-dir=\// {split($2,a,","); print a[1]}' "$conf" |
        while IFS= read -r d; do
            case "$d" in *[!A-Za-z0-9_./-]*|*/../*) continue;; esac
            for p in "$FS$d"/*.conf; do [ ! -f "$p" ] || printf '%s\n' "$p"; done
        done
    done | head -n 32 | while IFS= read -r conf; do
        [ "$(wc -c < "$conf")" -le 262144 ] || continue
        awk -v host="$entry" '
            function ipv4(v) {return v ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/}
            /^host-record=/ {
                sub(/^[^=]*=/,""); n=split($0,a,","); hit=0
                for (i=1;i<=n;i++) {sub(/\.$/,"",a[i]); if(tolower(a[i])==host) hit=1}
                if (hit) for (i=1;i<=n;i++) if(ipv4(a[i])) print a[i]
            }
            /^address=\// {
                sub(/^[^=]*=/,""); n=split($0,a,"/"); if (!ipv4(a[n])) next
                for (i=2;i<n;i++) {
                    v=tolower(a[i]); sub(/\.$/,"",v)
                    k=length(host)-length(v)
                    if (v!="" && (host==v || (k>0 && substr(host,k)=="." v))) {print a[n]; break}
                }
            }' "$conf"
    done
}

static_hosts() {
    [ -n "$entry" ] || return
    is_ip "$entry" && return
    # 仅遍历明确的 hosts 文件和目录，限制单文件大小及文件数。
    {
        dnsmasq_static
        static_hosts_files
    } | words
}

static_hosts_files() {
    local path f count=0
    {
        printf '%s\n' /etc/hosts /tmp/hosts
        for path in "$FS"/var/etc/dnsmasq.conf.* "$FS"/tmp/etc/passwall/acl/default/dnsmasq.conf; do
            [ -f "$path" ] || continue
            awk -F= '/^(addn-hosts|hostsdir)=\// {print $2}' "$path"
        done
        uci -q show dhcp 2>/dev/null | awk -v q="'" '
            /\.addnhosts=/ {sub(/^[^=]*=/,""); gsub(q," "); for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}'
    } | while IFS= read -r path; do
        case "$path" in /*) ;; *) continue;; esac
        case "$path" in *[!A-Za-z0-9_./-]*|*/../*) continue;; esac
        if [ -d "$FS$path" ]; then set -- "$FS$path"/*; else set -- "$FS$path"; fi
        for f do
            [ -f "$f" ] && [ -r "$f" ] || continue
            count=$((count + 1))
            [ "$count" -le 64 ] || break 2
            [ "$(wc -c < "$f")" -le 262144 ] || continue
            awk -v name="$entry" '
                {sub(/#.*/,""); if ($1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next}
                {for(i=2;i<=NF;i++) {n=tolower($i); sub(/\.$/,"",n); if(n==name) print $1}}
                ' "$f"
        done
    done
}

probe_port() {
    local address p="$2" n=0 help
    have timeout && have nc && valid_port "$p" || { printf '%s\n' '能力不可用'; return; }
    help=$(timeout 1 nc --help </dev/null 2>&1) || :
    for address in $1; do
        is_ip "$address" || continue
        n=$((n + 1))
        [ "$n" -le 2 ] || break
        # 只打开 IPv4 TCP。按工具帮助选择 zero-I/O 或兼容的 EOF 读写。
        if printf '%s\n' "$help" | grep -Eq '(^|[ \t])-z([ \t]|$)|\[-[^]]*z'; then
            set -- -z "$address" "$p"
        elif printf '%s\n' "$help" | grep -Eq '(^|[ \t])-w([ \t]|$)'; then
            set -- -w 2 "$address" "$p"
        else
            set -- "$address" "$p"
        fi
        if timeout 3 nc "$@" </dev/null >/dev/null 2>&1; then
            printf '可达 %s:%s\n' "$address" "$p"; return
        fi
    done
    if [ "$n" = 0 ]; then printf '%s\n' '无可探测 IPv4'; else printf '%s\n' '未证实可达'; fi
}

network_topology() {
    local n dev info fields addr up lease
    lan_summary= wan_summary= topology= lan_devices= link_devices=
    if have ubus && have jsonfilter; then
        for n in $lan_networks $wan_networks; do
            valid_token "$n" || continue
            info=$(ubus -t 2 call "network.interface.$n" status 2>/dev/null) || continue
            fields=$(jsonfilter -s "$info" -e '@.l3_device' -e '@.up' -e '@["ipv4-address"][*].address' 2>/dev/null)
            dev=$(printf '%s\n' "$fields" | sed -n '1p')
            valid_token "$dev" || continue
            up=$(printf '%s\n' "$fields" | sed -n '2p')
            case "$up" in true|false|1|0) ;; *) continue;; esac
            addr=$(printf '%s\n' "$fields" | awk 'NR>2 && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print}' | words)
            if has_word "$lan_networks" "$n"; then
                lan_summary="$lan_summary $n/$dev:${addr:-无IPv4}"
                lan_devices="$lan_devices $dev"
            else
                wan_summary="$wan_summary $n/$dev:${addr:-无IPv4}"
            fi
            topology="$topology $n/$dev/$up/$addr"
            link_devices="$link_devices $dev"
        done
    fi
    lease_paths=/tmp/dhcp.leases
    for lease in $(uci -q show dhcp 2>/dev/null |
        awk -F"'" '/\.leasefile=\047\// {print $2}' | head -n 8); do
        case "$lease" in /*) ;; *) continue;; esac
        case "$lease" in *[!A-Za-z0-9_./-]*|*/../*) continue;; esac
        has_word "$lease_paths" "$lease" || lease_paths="$lease_paths $lease"
    done
}
network_sample() {
    local kind="${1:-manual}" stamp dev mesh p lease path carrier
    stamp=$(clock_s)
    if [ "$kind" != fast ] && { [ "$kind" != monitor ] || [ -z "${topology_at:-}" ] ||
       [ "$((stamp - topology_at))" -ge 30 ]; }; then
        network_topology
        topology_at=$stamp
    fi
    event=$topology
    for dev in $link_devices; do
        for p in "$FS/sys/class/net/$dev" "$FS/sys/class/net/$dev"/brif/*; do
            mesh=${p##*/}
            valid_token "$mesh" || continue
            path="$FS/sys/class/net/$mesh/carrier"
            if [ -r "$path" ]; then
                IFS= read -r carrier 2>/dev/null < "$path" || carrier=?
                event="$event $mesh/$carrier"
            fi
        done
    done
    event=$(
        {
            printf '%s\n' "$event"
            if [ -n "$lan_devices" ] && [ -r "$FS/proc/net/arp" ]; then
                printf '%s\n' arp
                awk -v links=" $lan_devices " '$3=="0x2" && index(links," " $6 " ") {print $1 "/" $4}' "$FS/proc/net/arp" | sort
            fi
            # 普通租约续期不改变指纹。
            for lease in $lease_paths; do
                path="$FS$lease"
                [ -r "$path" ] || continue
                printf 'lease %s\n' "$lease"
                awk 'NF>=3 {print $2 "/" $3}' "$path" | sort
            done
        } | snapshot_digest
    ) || { event=; return 1; }
}

version_info() {
    local f
    f="$FS/etc/openwrt_release"
    firmware=$(awk -F"'" '/^(DISTRIB_DESCRIPTION|DISTRIB_TARGET)=/ {printf "%s ", $2}' "$f" 2>/dev/null | clean)
    architecture=$(uname -m 2>/dev/null)
    passwall_version=
    if have opkg; then
        passwall_version=$(opkg status luci-app-passwall 2>/dev/null | awk '/^Version:/ {print $2; exit}' | clean)
    elif have apk; then
        passwall_version=$(apk info -v luci-app-passwall 2>/dev/null | head -n 1 | clean)
    fi
    engine_version=
    if [ -n "$core" ] && [ -n "$core_start" ] && have timeout; then
        engine_version=$(timeout 3 "$FS/proc/$core_pid/exe" version 2>/dev/null | head -n 1 | clean)
    fi
    space_kb=$(df -Pk "$FS/etc" 2>/dev/null | awk 'END {print $4}')
    mem_kb=$(awk '/^MemAvailable:/ {print $2; hit=1} /^MemFree:/ {free=$2} END {if(!hit)print free}' "$FS/proc/meminfo" 2>/dev/null)
}
