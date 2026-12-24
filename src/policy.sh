# 探测结果与恢复决策。相同的记录用于交互诊断及自动监控。
options() {
    lan_networks= wan_networks=
    trusted_dns= switch_dns= tcp_reconnect=0 nft_reconnect=1 reconnect_client= core_reconnect=0 auto_restart=0 monitor_interval=5 confirmations=3 boot_wait=45 cooldown=300
    fast_interval=3 link_interval=5 local_interval=15 external_interval=300 external_event_interval=30
    resource_interval=60 environment_interval=300 dns_cooldown=30 runtime_cooldown=60 incident_limit=2
    passwall_log_manage=0 passwall_log_file_mib=2 passwall_log_total_mib=8 tmp_pressure_pct=85
    local k v lo hi
    if [ -r "$CONFIG" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                lan_networks|wan_networks)
                    case "$v" in ''|*[!A-Za-z0-9_.\ -]*) continue;; esac
                    if [ "$k" = lan_networks ]; then lan_networks="$v"; else wan_networks="$v"; fi;;
                trusted_dns) if [ -z "$v" ] || is_ip "$v"; then trusted_dns=$v; fi;;
                switch_dns) if [ -z "$v" ] || is_ip "$v"; then switch_dns=$v; fi;;
                tcp_reconnect|nft_reconnect|core_reconnect)
                    case "$v" in 0|1) export "$k=$v";; *) export "$k=0";; esac;;
                reconnect_client) if is_ip "$v"; then reconnect_client=$v; else reconnect_client=; fi;;
                auto_restart) case "$v" in 0|1) auto_restart=$v;; esac;;
                boot_wait) if small_number "$v" 10 600; then boot_wait=$v; fi;;
                passwall_log_manage) case "$v" in 0|1) passwall_log_manage=$v;; esac;;
                *)
                    case "$k" in
                        fast_interval|link_interval) lo=3 hi=60;; local_interval) lo=15 hi=300;;
                        external_event_interval|dns_cooldown|resource_interval) lo=30 hi=3600;;
                        runtime_cooldown) lo=60 hi=3600;;
                        cooldown|external_interval|environment_interval) lo=300 hi=3600;;
                        passwall_log_file_mib|passwall_log_total_mib) lo=1 hi=256;;
                        tmp_pressure_pct) lo=50 hi=99;; *) continue;;
                    esac
                    if small_number "$v" "$lo" "$hi"; then export "$k=$v"; fi;;
            esac
        done < "$CONFIG"
    fi
    [ -n "$lan_networks" ] || lan_networks=$(zone_networks lan)
    [ -n "$wan_networks" ] || wan_networks=$(zone_networks wan)
    lan_networks=${lan_networks:-lan}
    wan_networks=${wan_networks:-wan}
}
zone_networks() {
    local section
    section=$(uci -q show firewall 2>/dev/null | awk -F= -v name="$1" -v q="'" '
        $1 ~ /\.name$/ && $2==q name q {sub(/\.name$/,"",$1); print $1; exit}')
    [ -n "$section" ] || return 0
    uci_get "$section.network" | awk '/^[A-Za-z0-9_. -]+$/ {print}'
}
small_number() {
    case "$1" in ''|*[!0-9]*|0[0-9]*) return 1;; esac
    [ "${#1}" -le 4 ] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]
}
overlap() {
    local a
    for a in $1; do has_word "$2" "$a" && return 0; done
    return 1
}
evidence() {
    local dst addr
    actual= matches= old_seen= unknown_count=0
    actual=$(printf '%s\n' "$remote" | awk '{print $1}' | words)
    for dst in $actual; do
        addr=${dst%:*}
        if [ "${dst##*:}" = "$port" ] && has_word "$local_ips" "$addr"; then
            matches="${matches:+$matches }$dst"
        elif has_word "$prior_good" "$dst"; then
            old_seen="${old_seen:+$old_seen }$dst"
        else
            unknown_count=$((unknown_count + 1))
        fi
    done
}
classify() {
    issue=none reason=路由器侧未证实异常
    if [ "$enabled" != 1 ]; then issue=inactive; reason=PassWall全局未启用或不可识别; return; fi
    if [ -z "$entry" ] || [ -z "$port" ] || [ "$profile" = unknown ]; then
        issue=unknown reason=入口配置或版本映射无法确认; return
    fi
    if [ -z "$core_pid" ]; then issue=not_running; reason=未确认PassWall主防火墙代理进程; return; fi
    if [ -n "$complex$runtime_complex" ] || [ "$main_runtime" != 1 ] ||
       [ -z "$run_node" ] || [ -z "$run_host" ]; then
        issue=complex reason=${complex:-${runtime_complex:-运行节点或生成配置无法安全映射}}; return
    fi
    if [ "$run_port" != "$port" ]; then
        issue=runtime_drift reason=实际代理配置端口与当前全局节点不一致; return
    fi
    if [ "$run_host" != "$entry" ]; then
        if is_ip "$run_host" && ! is_ip "$entry"; then
            if ! has_word "$local_ips $trusted_ips" "$run_host"; then
                issue=suspect_ip reason=运行配置使用未被本轮DNS证实的IPv4; return
            fi
        else
            issue=runtime_drift reason=实际代理配置入口与当前全局节点不一致; return
        fi
    fi
    if [ "$run_node" != "$desired" ]; then
        issue=suspect_node reason=记录的运行节点与当前节点不同但入口相同; return
    fi
    if [ -n "$host_ips" ] && [ -n "$trusted_ips" ] && ! overlap "$host_ips" "$trusted_ips"; then
        issue=hosts reason=静态hosts与对照DNS不同; return
    fi
    if [ "$local_state" = failed ]; then
        if [ "$trusted_successes" -ge 2 ] && [ -z "$host_ips" ] && [ -n "$dns_targets" ] && [ "$resolver_count" = 1 ] &&
           overlap "$trusted_common" "$known_local_ips"; then
            issue=dns_fault reason=本机A查询失败且独立解析两次与先前本机结果相容
        else
            issue=dns_unknown reason=本机A查询失败或超时，缺少可干预证据
        fi
        return
    fi
    if [ -n "$local_ips" ] && [ -n "$trusted_ips" ] && ! overlap "$local_ips" "$trusted_ips"; then
        issue=dns_divergence reason=DNS结果无交集，可能是缓存、分线路解析或正常轮询; return
    fi
    if [ -n "$old_seen" ]; then
        issue=old_connection reason=仍观察到历史入口TCP连接，归属及可关闭性未确认; return
    fi
    if [ -z "$matches" ]; then
        issue=unverified reason=未观察到当前入口的可归属IPv4已建立TCP; return
    fi
}
anomaly_key() {
    local targets=
    if [ "$issue" = dns_fault ]; then targets=${dns_targets:-}; fi
    printf '%s/%s/%s/%s/%s/%s/%s/%s/%s/%s\n' "$issue" "$desired" "$entry" "$port" \
        "$core_pid" "$core_start" "$run_node" "$run_host" "$run_port" "$targets"
}
can_repair() {
    case "$issue" in runtime_drift|dns_fault) return 0;; *) return 1;; esac
}
read_dns_cache() {
    trusted_ips= trusted_successes=0 trusted_at=-1 trusted_previous= trusted_common=
    if [ -r "$STATE/trusted" ]; then
        local cache_key
        { IFS= read -r cache_key &&
          IFS= read -r trusted_at &&
          IFS= read -r trusted_successes &&
          IFS= read -r trusted_previous &&
          { IFS= read -r trusted_common || trusted_common=; }; } < "$STATE/trusted" ||
            { trusted_at=-1; trusted_successes=0; trusted_previous=; trusted_common=; }
        case "$trusted_at:$trusted_successes" in :*|*:|*[!0-9:]*) trusted_at=-1; trusted_successes=0;; esac
        if [ "$cache_key" != "$trusted_dns/$entry" ] || [ "$trusted_at" -lt 0 ] ||
           [ "$now" -lt "$trusted_at" ] || [ "$((now - trusted_at))" -ge "$((external_interval * 2))" ]; then
            trusted_successes=0 trusted_previous= trusted_common=
        fi
        [ "$trusted_successes" -eq 0 ] || trusted_ips=$trusted_previous
    fi
}
probe_external() {
    local fresh ip common= hits=0 early_at request_at elapsed
    [ -n "$trusted_dns" ] && [ -n "$entry" ] && [ "$trusted_dns" != "$resolver" ] || return
    is_ip "$entry" && return
    request_at=$trusted_at
    if [ -r "$STATE/trusted-request" ]; then
        read -r request_at < "$STATE/trusted-request" || request_at=$trusted_at
        case "$request_at" in ''|*[!0-9]*) request_at=$trusted_at;; esac
    fi
    elapsed=$((now - request_at))
    if [ "$request_at" -ge 0 ] && [ "$elapsed" -lt "$external_interval" ]; then
        [ "${1:-}" = event ] && [ "$elapsed" -ge "$external_event_interval" ] || return 0
        early_at=-1
        if [ -r "$STATE/trusted-early" ]; then read -r early_at < "$STATE/trusted-early" || early_at=-1; fi
        case "$early_at" in -1) ;; ''|*[!0-9]*) return 0;; esac
        [ "$early_at" = -1 ] || [ "$((now - early_at))" -ge "$external_interval" ] || return 0
        write_state trusted-early "$now" || return 0
    fi
    write_state trusted-request "$now" || return 0
    # 独立限额跨节点切换共享，失败也计入探测间隔。
    fresh=$(query_a "$entry" "$trusted_dns")
    if [ -n "$fresh" ]; then
        hits=1
        for ip in $fresh; do
            if has_word "$trusted_previous" "$ip"; then common="${common:+$common }$ip"; fi
        done
        [ -z "$common" ] || hits=2
    fi
    write_state trusted "$trusted_dns/$entry" "$now" "$hits" "$fresh" "$common" || return
    trusted_at=$now trusted_ips=$fresh trusted_successes=$hits trusted_common=$common
}
node_sample() {
    local kind="$1" signature path
    signature=
    if [ "$kind" = monitor ]; then
        set --
        for path in /etc/config/passwall /tmp/.uci/passwall "${passwall_tmp:-/tmp/etc/passwall}/var"; do
            [ ! -f "$FS$path" ] || set -- "$@" "$FS$path"
        done
        if [ "$#" -gt 0 ]; then signature=$(stat -c '%i:%Y:%Z:%s' "$@" 2>/dev/null); fi
        signature="$core_pid/$core_start/$signature"
        if [ "$signature" = "${node_signature:-}" ]; then
            local elapsed=$((now - ${node_checked_at:-0}))
            if [ "$elapsed" -lt 15 ] || { [ "${early_check:-0}" = 0 ] && [ "$elapsed" -lt 30 ]; }; then
                return 0
            fi
        fi
    fi
    if [ "$kind" != monitor ] || [ "$((now - ${profile_checked_at:-0}))" -ge 30 ]; then
        source_profile
        profile_checked_at=$now
    fi
    load_node
    node_signature=$signature
    node_checked_at=$now
}
inspect() {
    local kind="$1" new_key elapsed resolvers
    now=$(clock_s)
    if [ "${socket_order_checked:-0}" = 0 ]; then
        socket_order=$(socket_byte_order)
        socket_order_checked=1
    fi
    case "$now" in ''|*[!0-9]*) now=0;; esac
    processes
    node_sample "$kind"
    # 主实例判定依赖最新的 PassWall 源码映射。
    if [ "$profile" != global ]; then main_runtime=0; fi
    runtime_sample "$kind"
    resolvers=$(nameserver_v4 | words)
    resolver=${resolvers%% *}
    set -- $resolvers
    resolver_count=$#
    new_key="$entry/$port/$resolver"
    [ "$new_key" = "$local_key" ] || known_local_ips=
    elapsed=$((now - local_at))
    dns_sampled=0
    if is_ip "$entry"; then
        local_ips=$entry local_state=literal
    elif [ -z "$entry" ] || [ -z "$resolver" ] || ! have timeout || ! have nslookup; then
        local_ips= local_state=unsupported
    elif [ "$kind" != monitor ] || [ "$new_key" != "$local_key" ] ||
         [ "$elapsed" -ge "$local_interval" ] ||
         { [ "${early_check:-0}" = 1 ] && [ "$elapsed" -ge 15 ]; }; then
        local_ips=$(query_a "$entry" "$resolver")
        local_state=failed
        if [ -n "$local_ips" ]; then
            local_state=ok
            known_local_ips=$local_ips
        fi
        local_at=$now dns_sampled=1
    fi
    if [ "$kind" != monitor ] || [ "$new_key" != "$local_key" ] || [ "$dns_sampled" = 1 ]; then
        host_ips=$(static_hosts)
    fi
    local_key=$new_key
    read_dns_cache
    [ "$kind" != monitor ] || probe_external
    remote=$(remote_tcp) && socket_read=已读 || socket_read=不可核实
    dns_targets=
    if [ "$kind" != monitor ] || [ "$local_state" = failed ]; then
        dns_targets=$(dnsmasq_targets)
    fi
    evidence
    classify
}

snapshot() {
    printf 'PassWall映射 %s｜内核 %s｜PID %s｜配置节点 %s｜PassWall 缓存节点 %s\n' \
        "$profile" "${cores:-未识别}" "${core_pid:-无}" "${desired:-无}" "${run_node:-无}"
    printf '节点名称 %s｜预期入口 %s:%s｜进程参数指向的配置文件 %s:%s\n' \
        "${remark:-无}" "${entry:-未知}" "${port:-未知}" "${run_host:-未知}" "${run_port:-未知}"
    printf '系统A %s (%s)｜独立A %s｜静态hosts %s\n' \
        "${local_ips:-无}" "${local_state:-未知}" "${trusted_ips:-无}" "${host_ips:-无}"
    printf '已匹配TCP %s｜历史入口TCP %s｜其他核心TCP %s 条｜观测远端 %s\n' \
        "${matches:-无}" "${old_seen:-无}" "$unknown_count" "${actual:-无}"
    printf 'DNS运行组件 %s｜配置DNS模式 %s/%s %s｜可刷新实例 %s｜%s\n' \
        "${dns_seen:-未识别}" "${dns_shunt:-未知}" "${dns_mode:-未知}" "$run_dns" "${dns_targets:-无}" "${run_routes:-路由规则未确认}"
    printf '套接字读取 %s｜字节序 %s\n' "${socket_read:-未知}" "${socket_order:-未知}"
    printf '判断 %s｜LIVE Studio 登录、直播及 Windows 缓存状态无法确认\n' "$reason"
}

log_snapshot() {
    # 节点名称可以是任意用户文本，避免把常见凭据格式带入日志。
    local remark="$remark"
    if printf '%s\n' "$remark" | grep -Eiq 'password|passwd|token|secret|uuid|private[ _-]?key|密码|密钥|://|[[:alnum:]_+=/-]{24,}'; then
        remark=已隐藏
    fi
    snapshot
}
