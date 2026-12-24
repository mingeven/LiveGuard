# Worker results are data in the private tmpfs directory. Only the parent schedules them.
topology_job() {
    network_topology
    write_state topology "$lan_summary" "$wan_summary" "$topology" "$lan_devices" "$link_devices" "$lease_paths"
}
environment_job() {
    local history integrity=待核对
    local firewall_summary
    firewall_audit || :
    history=$(maintenance_audit "$$" /usr/sbin/liveguard)
    if owned_or_absent "$CONFIG" '# LiveGuard owned configuration' && known_service; then integrity=已核对; fi
    source_profile
    if audit_blocked "$history"; then
        write_state environment "完整检查 PassWall 映射 $profile｜防火墙 ${firewall_summary:-未知}｜配置 $integrity｜存在活动维护冲突"
    else
        write_state environment "完整检查 PassWall 映射 $profile｜防火墙 ${firewall_summary:-未知}｜配置 $integrity｜未发现活动维护冲突"
    fi
}
local_dns_job() {
    local address
    address=$(query_a "$entry" "$resolver")
    write_state local-result "$1" "$address" "$(static_hosts)"
}
accept_local_dns() {
    local serial address hosts
    [ -r "$STATE/local-result" ] || return 1
    { IFS= read -r serial && IFS= read -r address && IFS= read -r hosts; } < "$STATE/local-result" || return 1
    [ "$serial" = "$local_pending" ] && [ "$serial" != "$local_seen" ] &&
        [ "$local_requested_key" = "$local_key" ] || return 1
    local_seen=$serial local_at=$now dns_sampled=1
    host_ips=$hosts local_ips=$address
    if [ -n "$address" ]; then
        if [ -n "$known_local_ips" ] && ! overlap "$address" "$known_local_ips"; then external_event=event; fi
        local_state=ok known_local_ips=$address dns_misses=0
    else
        local_state=failed
        if [ "$dns_misses" = 0 ] && [ -n "$known_local_ips" ]; then external_event=event; fi
        dns_misses=$((dns_misses + 1))
    fi
}

# 每个风险层独立。DNS 最多保留最近 12 个故障键的冷却和失败次数。
dns_health_action() {
    local key="$1" started="$2" confirmed="$now" at failures keys result=失败
    repair_lock || return 0
    [ ! -e "$PAUSED" ] && [ ! -d "$LIFECYCLE" ] || return 0
    keys=
    [ ! -r "$STATE/dns-budget" ] || keys=$(cat "$STATE/dns-budget")
    at=0 failures=0
    read -r at failures <<EOF_DNS_BUDGET
$(printf '%s\n' "$keys" | awk -v k="$key" '$1==k {print $2, $3; exit}')
EOF_DNS_BUDGET
    case "$at:$failures" in :*|*:|*[!0-9:]*) at=0 failures=0;; esac
    [ "$failures" -lt "$incident_limit" ] && { [ "$at" = 0 ] || [ "$((now-at))" -ge "$dns_cooldown" ]; } || return 0
    inspect verify
    [ "$issue" = dns_fault ] && [ "$(anomaly_key)" = "$key" ] && [ ! -e "$PAUSED" ] || return 0
    at=$(clock_s)
    log_event "DNS 恢复开始 首见=${started}s 确认=${confirmed}s 修复开始=${at}s 代理重启=否 连接处理=否"
    if refresh_dns >/dev/null; then
        write_state last-dns "$(date '+%Y-%m-%d %H:%M:%S %z')" || :
        inspect verify
        if [ "$local_state" = ok ]; then
            failures=0 result=解析恢复
            [ -z "$matches" ] || result=解析恢复且观测到预期入口
            write_state event "DNS $(clock_s) $$" || :
        else
            failures=$((failures+1))
        fi
    else
        failures=$((failures+1))
    fi
    write_state dns-budget "$key $(clock_s) $failures" \
        "$(printf '%s\n' "$keys" | awk -v k="$key" 'NF==3 && $1!=k && ++n<=11')" || :
    write_state last-repair "最近 DNS 恢复 ${result}｜修复耗时 $(($(clock_s)-at))s｜续播耗时未知" || :
    log_event "DNS 恢复结束 耗时=$(($(clock_s)-at))s 结果=$result 代理重启=否 连接处理=否"
}

runtime_health_action() {
    local key="$1" first="$2" last_at=0 last_key= begin probe
    if [ -r "$STATE/runtime-check" ]; then read -r last_at last_key < "$STATE/runtime-check" || last_at=0; fi
    case "$last_at" in ''|*[!0-9]*) last_at=0;; esac
    if [ "$last_key" = "$key" ] && [ "$((now-last_at))" -lt "$runtime_cooldown" ]; then return 0; fi
    inspect verify
    [ "$(anomaly_key)" = "$key" ] || return 0
    begin=$(clock_s)
    write_state runtime-check "$begin $key" || return 0
    load_budget
    if auto_restart_allowed && [ "$budget_hits" -lt "$incident_limit" ] &&
       { [ "$budget_hits" = 0 ] || [ "$((now-budget_at))" -ge "$cooldown" ]; }; then
        incident_first=$first
        auto_step "$key"
    else
        probe=$(probe_port "$local_ips" "$port")
        log_event "运行状态复核 首见=${first}s 确认=${now}s IPv4端口=$probe 连接处理=否"
        write_state last-repair "最近运行状态复核 $probe｜复核耗时 $(($(clock_s)-begin))s｜续播耗时未知" || :
    fi
}

observing() {
    local until_s
    [ -e "$STATE/observe-until" ] || return 1
    read -r until_s < "$STATE/observe-until" || return 0
    case "$until_s" in ''|*[!0-9]*) return 0;; esac
    [ "$1" -ge "$until_s" ] || return 0
    return 1
}
confirmed_incident() {
    local required="$confirmations"
    observing "$now" && return 1
    [ "$now" -ge "$ready_at" ] && [ ! -e "$PAUSED" ] && [ ! -d "$LIFECYCLE" ] && can_repair || return 1
    if [ "$issue" = dns_fault ]; then required=2; fi
    if [ "$issue" != dns_fault ] || [ "$dns_sampled" = 1 ]; then
        [ "$count" -ge "$required" ] || count=$((count+1))
    fi
    [ "$count" -ge "$required" ]
}

daemon() {
    local daemon_start now ready_at
    local dns_pid= external_pid= resource_pid= topo_pid= env_pid= recovery_pid= quick_pid= quick_due=0
    local fast_due=0 link_due=0 resource_due=0 topo_due=0 env_due=0 pressure_due=0
    local last_fast= last_event= last_node= decision= last_snapshot=
    local local_pending=0 local_seen=0 local_requested_key= local_order_at=-99 dns_misses=0 dns_sampled=0
    local external_due=0 external_event= external_signature= last_external_signature=
    local last_good= last_dns= tracked= first=0 count=0 submitted= submitted_at=0 tmp_pct=0 pressure=0 hint= old_hint= force=0
    local key resolvers baseline listening new_key delay tmp_data
    local lan_summary= wan_summary= topology= lan_devices= link_devices= lease_paths=/tmp/dhcp.leases

    if have flock; then
        exec 8>>"$STATE/daemon.lock" || exit 1
        flock -n 8 || exit 1
    elif is_running; then
        exit 1
    fi
    daemon_start=$(stat_start "$$")
    [ -n "$daemon_start" ] || exit 1
    write_state schedule "$$ $daemon_start $VERSION $fast_interval $link_interval $local_interval $resource_interval $environment_interval $passwall_log_manage" || exit 1
    write_state daemon "$$ $daemon_start" || exit 1
    rm -f "$STATE/local-result"
    trap 'wait 2>/dev/null; exit 0' HUP INT TERM
    socket_order=$(socket_byte_order)
    now=$(clock_s)
    ready_at=$((now + boot_wait))
    env_due=$((now + 10))
    while :; do
        now=$(clock_s)
        case "$now" in ''|*[!0-9]*) sleep 1; continue;; esac
        for key in dns external resource topo env recovery quick; do
            # 变量名只来自固定任务列表；空槽才能启动。
            eval "delay=\${${key}_pid}"
            if [ -n "$delay" ] && ! kill -0 "$delay" 2>/dev/null; then
                wait "$delay" 2>/dev/null || :
                eval "${key}_pid="
            fi
        done
        if [ -r "$STATE/event" ]; then
            IFS= read -r hint < "$STATE/event" || hint=
            if [ "$hint" != "$old_hint" ]; then force=1 old_hint=$hint; fi
        fi
        if [ -z "$topo_pid" ] && { [ "$now" -ge "$topo_due" ] || [ "$force" = 1 ]; }; then
            topology_job 8>&- & topo_pid=$!
            topo_due=$((now+30))
        fi
        if [ -z "$env_pid$recovery_pid$quick_pid$resource_pid" ] && [ "$now" -ge "$env_due" ]; then
            environment_job 8>&- & env_pid=$!
            env_due=$((now+environment_interval))
        fi
        if [ "$now" -ge "$pressure_due" ]; then
            tmp_data=$(tmp_usage)
            tmp_pct=${tmp_data#* }
            case "$tmp_pct" in ''|*[!0-9]*) tmp_pct=0;; esac
            if [ "$tmp_pct" -ge "$tmp_pressure_pct" ]; then
                if [ "$pressure" = 0 ]; then resource_due=0 pressure=1; fi
            else pressure=0; fi
            pressure_due=$((now+10))
        fi
        if [ "$now" -ge "$fast_due" ] || [ "$force" = 1 ]; then
            fast_due=$((now+fast_interval))
            early_check=$force
            if [ "$force" = 1 ]; then node_signature=; fi
            if [ -r "$STATE/topology" ]; then
                { IFS= read -r lan_summary && IFS= read -r wan_summary && IFS= read -r topology &&
                    IFS= read -r lan_devices && IFS= read -r link_devices && IFS= read -r lease_paths; } < "$STATE/topology" || :
            fi
            if network_sample fast && [ "$event" != "$last_event" ]; then
                if [ -n "$last_event" ]; then
                    early_check=1
                    log_event '检测到 IPv4 接入、链路、邻居或租约变化'
                fi
                last_event=$event
            fi
            processes
            node_sample monitor
            [ "$profile" = global ] || main_runtime=0
            runtime_sample monitor
            listening=$(remote_tcp listen | words)
            new_key="$desired/$entry/$port"
            external_signature="$new_key/$runtime_cache_key"
            if [ "$external_signature" != "$last_external_signature" ]; then
                external_event=event last_external_signature=$external_signature
            fi
            baseline="$new_key/$runtime_cache_key/$listening/$last_event"
            if [ "$baseline" != "$last_fast" ] || [ "$force" = 1 ]; then
                if [ -n "$last_node" ] && [ "$last_node" != "$new_key" ]; then
                    write_state last-node "$(date '+%Y-%m-%d %H:%M:%S %z')" || :
                    prior_good=$last_good last_good= last_dns=
                    log_event "节点变化 预期入口 ${entry:-未知}:${port:-未知} PID ${core_pid:-无}"
                fi
                last_node=$new_key last_fast=$baseline
                link_due=0 local_order_at=-99
            fi
            force=0
            resolvers=$(nameserver_v4 | words)
            resolver=${resolvers%% *}
            set -- $resolvers
            resolver_count=$#
            new_key="$entry/$port/$resolver"
            if [ "$new_key" != "$local_key" ]; then
                local_key=$new_key local_ips= known_local_ips= host_ips= local_state=等待解析 dns_misses=0
                local_order_at=-99
            fi
        fi
        if [ -z "$resource_pid" ] && [ "$now" -ge "$resource_due" ]; then
            resource_check 8>&- & resource_pid=$!
            resource_due=$((now+resource_interval))
        fi
        if accept_local_dns; then link_due=0; fi
        if is_ip "$entry"; then local_ips=$entry local_state=literal; host_ips=
        elif [ -n "$entry" ] && [ -n "$resolver" ] && [ -z "$dns_pid" ] && have timeout && have nslookup; then
            delay=$local_interval
            if [ "$dns_misses" = 1 ] && [ -n "$known_local_ips" ]; then delay=$fast_interval; fi
            if [ "$((now-local_order_at))" -ge "$delay" ]; then
                local_pending=$((local_pending+1)) local_order_at=$now local_requested_key=$local_key
                local_dns_job "$local_pending" 8>&- & dns_pid=$!
            fi
        fi
        if [ -n "$trusted_dns" ] && [ -n "$entry" ] && [ -z "$external_pid" ] &&
           { [ "$now" -ge "$external_due" ] || [ -n "$external_event" ]; }; then
            ( read_dns_cache; probe_external "$external_event" ) 8>&- & external_pid=$!
            external_due=$((now+local_interval)) external_event=
        fi
        if [ "$now" -ge "$link_due" ]; then
            link_due=$((now+link_interval))
            read_dns_cache
            if [ -n "$last_dns" ] && [ -n "$local_ips" ] && [ "$local_ips" != "$last_dns" ]; then
                # 单独保留退出 A 集的端点，覆盖旧→双 A→新 A。
                prior_good=$(printf '%s\n' $prior_good $last_good | awk -F: -v ips="$local_ips" -v port="$port" '
                    BEGIN {n=split(ips,a," "); for(i=1;i<=n;i++) current[a[i]]=1}
                    (!($1 in current) || $2!=port) && !seen[$0]++ && ++k<=32 {printf "%s%s",sep,$0; sep=" "}')
                last_good=$(printf '%s\n' $last_good | awk -F: -v ips="$local_ips" -v port="$port" '
                    BEGIN {n=split(ips,a," "); for(i=1;i<=n;i++) current[a[i]]=1}
                    $1 in current && $2==port && !seen[$0]++ {printf "%s%s",sep,$0; sep=" "}')
            fi
            [ -z "$local_ips" ] || last_dns=$local_ips
            remote=$(remote_tcp) && socket_read=已读 || socket_read=不可核实
            dns_targets=
            if [ "$local_state" = failed ]; then dns_targets=$(dnsmasq_targets); fi
            evidence
            classify
            if [ -n "$matches" ]; then last_good=$(printf '%s\n' $last_good $matches | words | cut -c 1-700); fi
            key=$(anomaly_key)
            if [ "$key" != "$tracked" ]; then
                tracked=$key first=$now count=0 submitted=
                case "$issue" in none|unverified|inactive) ;; *)
                    log_event "异常首见 时间=${first}s $(log_snapshot)";; esac
            fi
            if confirmed_incident && [ "$submitted" != "$key" ] && [ -z "$recovery_pid$quick_pid" ]; then
                log_event "异常确认 首见=${first}s 确认=${now}s 检测耗时=$((now-first))s 类型=$issue"
                case "$issue" in
                    dns_fault) dns_health_action "$key" "$first" 8>&- & recovery_pid=$!;;
                    runtime_drift) runtime_health_action "$key" "$first" 8>&- & recovery_pid=$!;;
                esac
                submitted=$key submitted_at=$now
            fi
            # 同一异常可在各自冷却后复核，已经换键的故障不受此时钟阻挡。
            if [ "$submitted" = "$key" ]; then
                case "$issue" in dns_fault) delay=$dns_cooldown;; *) delay=$runtime_cooldown;; esac
                if [ "$((now-submitted_at))" -ge "$delay" ]; then submitted=; fi
            fi
            if [ -z "$recovery_pid$quick_pid" ] && [ "$now" -ge "$quick_due" ] &&
               { [ -n "$switch_dns" ] || [ "$tcp_reconnect" = 1 ]; }; then
                quick_due=$((now+5))
                quick_tick 8>&- & quick_pid=$!
            fi
            dns_sampled=0
            decision=$(snapshot; printf '监听 IPv4 %s\n' "${listening:-未知}")
            if [ "$decision" != "$last_snapshot" ]; then
                write_state snapshot "$decision" && last_snapshot=$decision
            fi
        fi
        sleep 1
    done
}
