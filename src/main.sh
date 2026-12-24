uninstall() {
    local path stopped
    mkdir "$LIFECYCLE" 2>/dev/null ||
        { printf '%s\n' '安装、升级或卸载正在执行。' >&2; return 1; }
    trap 'rmdir "$LIFECYCLE" 2>/dev/null || :' EXIT
    trap 'exit 1' HUP INT TERM
    if have flock; then repair_lock || return 1; fi
    owned_or_absent "$INIT" '# LiveGuard owned service' &&
        [ ! -L "$FS/usr/sbin/liveguard" ] && grep -Fqx '# LiveGuard owned runtime' "$FS/usr/sbin/liveguard" &&
        owned_or_absent "$CONFIG" '# LiveGuard owned configuration' &&
        paused_path_owned ||
        { printf '%s\n' '无法确认 LiveGuard 文件归属，取消卸载。' >&2; return 1; }
    if [ -x "$INIT" ]; then "$INIT" stop 9>&- >/dev/null 2>&1 || :; fi
    stopped=0
    for path in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if procd_unregistered && ! is_running; then stopped=1; break; fi
        sleep 1
    done
    if [ "$stopped" = 1 ] && [ -x "$INIT" ]; then
        "$INIT" disable 9>&- >/dev/null 2>&1 && ! "$INIT" enabled 9>&- >/dev/null 2>&1 || stopped=0
    fi
    for path in "$FS/etc/rc.d/S98liveguard" "$FS/etc/rc.d/K12liveguard"; do
        if [ -L "$path" ] || [ -e "$path" ]; then stopped=0; fi
    done
    [ "$stopped" = 1 ] ||
        { printf '%s\n' '服务未能停止或取消自启动，请检查后重试。' >&2; return 1; }
    if [ "$1" = --keep ];then
        b=$(mktemp -d "$FS/etc/lg.saved.XXXXXX") || return 1
        echo "$b"
        for path in "$CONFIG" "$STATE"/events.log*;do
            [ ! -f "$path" ] || cp -p "$path" "$b/" || return 1
        done
    fi
    b=$FS/etc/.lg20.previous
    if [ -d "$b" ] && [ ! -L "$b" ] && [ -f "$b/owner" ] && grep -qx LG20 "$b/owner";then
        for path in owner sums restore bin init conf state;do rm -f "$b/$path" || return 1;done
        rmdir "$b" || return 1
    fi
    # 最后移除命令入口，部分文件删除失败后允许重试卸载。
    rm -f "$CONFIG" "$PAUSED" "$INIT" && rm -rf "$STATE" &&
        rm -f "$FS/usr/sbin/liveguard" ||
        { printf '%s\n' '部分 LiveGuard 文件未能删除，可重试卸载。' >&2; return 1; }
    printf '%s\n' 'LiveGuard 已卸载。'
}

manual() {
    if [ "$1" = --dry-run ]; then
        inspect manual
        snapshot
        plan
        return
    fi
    repair_lock || return 1
    inspect manual
    plan
    if ! can_repair; then return 0; fi
    run_recovery manual
}
main() {
    local command="${1:-help}" fmt r pid ticks rss available history
    case "$command" in
        version) [ "$#" -eq 1 ] || return 2; printf 'LiveGuard V%s 测试版\n' "$VERSION"; return;;
        help|-h|--help)
            printf '%s\n' 'status 状态｜check 诊断｜refresh DNS' \
                'repair --dry-run 预览｜repair 恢复｜logs 日志' \
                'pause 暂停｜resume 恢复/重置｜update 文件 升级｜version｜uninstall'
            return;;
    esac
    [ "$(id -u)" = 0 ] || { printf '%s\n' '请使用路由器 root 账号执行。' >&2; return 1; }
    command="${1:-help}"
    shift
    case "$command:$#" in
        repair:1) [ "$1" = --dry-run ] || return 2;;
        internal-conflicts:2) maintenance_audit "$1" "$2"; return;;
        update:1|*:0) ;;
        *) return 2;;
    esac
    case "$command" in
        internal-ready) is_running; return;;
        internal-stopped) procd_unregistered; return;;
        internal-process-count) daemon_process_count; return;;
    esac
    case "$command" in
        status|check|logs|internal-conflicts|repair)
            if [ "$command:${1:-}" = repair: ] && ! state_init; then return 1; fi;;
        *) state_init || { printf '%s\n' '无法安全初始化 LiveGuard 临时目录。' >&2; return 1; };;
    esac
    if [ "$command" = internal-event ]; then write_state event "$(clock_s) $$"; return; fi
    prior_good= local_at=0 local_key= host_ips= local_state=unsupported known_local_ips=
    options
    source_profile
    profile_checked_at=$(clock_s)
    case "$command" in
        daemon) daemon;;
        internal-conflicts) maintenance_audit;;
        status)
            printf 'LiveGuard V%s 测试版\n' "$VERSION"
            if is_running; then printf '%s\n' '监控运行中。'; else printf '%s\n' '监控未运行。'; fi
            if [ -x "$INIT" ] && "$INIT" enabled >/dev/null 2>&1; then
                printf '%s\n' '开机自启动已启用。'
            else
                printf '%s\n' '开机自启动未确认。'
            fi
            load_budget
            if [ -e "$PAUSED" ]; then printf '%s\n' '运行模式 仅监控（已暂停）。'
            elif observing "$(clock_s)"; then printf '%s\n' '运行模式 安装观察期，仅监控。'
            elif ! have flock; then printf '%s\n' '运行模式 仅监控（缺少 flock）。'
            elif [ "$budget_hits" -ge "$incident_limit" ]; then printf '%s\n' '运行模式 仅监控（恢复预算耗尽）。'
            else printf '%s\n' '运行模式 监控及按条件恢复。'; fi
            if [ -r "$STATE/daemon" ] && is_running; then
                read -r pid ticks < "$STATE/daemon"
                rss=$(awk '/^VmRSS:/ {print $2; exit}' "$FS/proc/$pid/status" 2>/dev/null)
            fi
            available=$(awk '/^MemAvailable:/ {print $2; exit}' "$FS/proc/meminfo" 2>/dev/null)
            printf '资源 守护 RSS %s KiB｜系统可用内存 %s KiB\n' "${rss:-未确认}" "${available:-未确认}"
            printf '自动重启开关 %s｜恢复预算使用 %s/%s（每次开机）\n' "$auto_restart" "$budget_hits" "$incident_limit"
            printf '检测周期 秒｜状态 %s｜链路 %s｜本机DNS %s｜资源 %s｜环境 %s\n' "$fast_interval" "$link_interval" "$local_interval" "$resource_interval" "$environment_interval"
            printf '冷却 秒｜DNS %s｜运行复核 %s｜原生重启 %s｜独立DNS %s（事件最小间隔 %s）\n' "$dns_cooldown" "$runtime_cooldown" "$cooldown" "$external_interval" "$external_event_interval"
            if [ "$passwall_log_manage" = 1 ]; then printf '%s\n' 'PassWall 日志自动保护已授权。'
            else printf '%s\n' 'PassWall 日志保护仅报告。'; fi
            if [ -r "$STATE/last-node" ]; then printf '最近一次节点变化 %s\n' "$(cat "$STATE/last-node")"; fi
            if [ -r "$STATE/last-dns" ]; then printf '最近一次 DNS 刷新 %s\n' "$(cat "$STATE/last-dns")"; fi
            printf '入口快速对照 %s｜TCP 定向重连 %s｜ss %s\n' "${switch_dns:-未配置}" "$tcp_reconnect" "$(if have ss; then printf 可用待验; else printf 未提供; fi)"
            printf '备用 nft %s｜实例重生 %s｜最近 %s\n' "$nft_reconnect" "$core_reconnect" "$(cat "$STATE/quick-method" 2>/dev/null || printf 未尝试)"
            [ ! -e "$STATE/quick-pending" ] || printf '%s\n' '定向重连待新 TCP 进展核验，禁止重复关闭。'
            for fmt in quick-status last-repair resources environment; do if [ -r "$STATE/$fmt" ]; then cat "$STATE/$fmt"; fi; done
            if [ "$budget_hits" -gt 0 ]; then
                r=$((cooldown-$(clock_s)+budget_at))
                [ "$r" -gt 0 ] || r=0
                printf '原生重启冷却剩余 %s 秒\n' "$r"
            fi
            if [ -r "$STATE/dns-budget" ]; then
                awk -v now="$(clock_s)" -v gap="$dns_cooldown" -v cap="$incident_limit" 'NF==3 {
                    if(now-$2<gap) active++
                    if($3>=cap) blocked++
                } END {printf "DNS 冷却中故障 %d｜已熔断故障 %d\n",active,blocked}' "$STATE/dns-budget"
            fi
            if [ -r "$STATE/snapshot" ] && is_running; then
                cat "$STATE/snapshot"
            else
                printf '%s\n' '暂无运行快照，可执行 liveguard check。'
            fi;;
        check)
            inspect manual
            network_sample || printf '%s\n' 'LAN 变化指纹暂不可用。'
            version_info
            firewall_audit || :
            printf '固件 %s｜架构 %s｜PassWall %s｜当前内核版本 %s\n' \
                "${firmware:-未知}" "$architecture" "${passwall_version:-未知}" "${engine_version:-未知}"
            printf 'IPv4 LAN %s｜IPv4 WAN %s｜防火墙 %s｜系统解析器 %s\n' \
                "${lan_summary:-未知}" "${wan_summary:-未知}" "$firewall_summary" "${resolver:-无}"
            printf '剩余存储 %s KiB｜系统可用内存 %s KiB\n' "${space_kb:-未知}" "${mem_kb:-未知}"
            printf '临时空间 %s KiB｜静态 hosts 外部样式条目 %s｜内核挂载 %s\n' \
                "$(free_kib "$FS/tmp")" "$(audit_host_count)" "$(audit_mounts | head -n 10 | words)"
            history=$(maintenance_audit)
            audit_print "$history"
            if audit_blocked "$history"; then printf '%s\n' '冲突状态 存在活动维护风险。'
            else printf '%s\n' '冲突状态 未发现活动阻断项。'; fi
            snapshot
            printf '入口 TCP 探测 %s（仅验证端口）。\n' "$(probe_port "$local_ips" "$port")";;
        refresh)
            repair_lock || return 1
            inspect manual
            refresh_dns
            r=$?
            log_event "手动DNS刷新返回 $r"
            if [ "$r" = 0 ]; then
                write_state last-dns "$(date '+%Y-%m-%d %H:%M:%S %z')" || :
                recovery_check
                write_state event "DNS $(clock_s) $$" || :
            fi
            return "$r";;
        repair) manual "${1:-}";;
        logs)
            for fmt in events.log.1 events.log; do
                [ ! -f "$STATE/$fmt" ] || cat "$STATE/$fmt"
            done
            if [ ! -f "$STATE/events.log" ]; then printf '%s\n' '暂无故障或修复日志。'; fi;;
        pause)
            repair_lock && paused_path_owned || return 1
            [ -e "$PAUSED" ] || printf '%s\n' 'LiveGuard pause' > "$PAUSED" || return 1
            log_event '用户暂停自动恢复'
            printf '%s\n' '自动恢复已暂停，诊断继续。';;
        resume)
            repair_lock && paused_path_owned || return 1
            rm -f "$PAUSED" "$STATE/budget" "$STATE/dns-budget" "$STATE/runtime-check" "$STATE/quick-pending" "$STATE/quick-respawn" "$STATE/quick-method" "$STATE/quick-attempt" "$STATE/quick-cooldown" "$STATE/quick-progress" "$STATE/quick-stall" "$STATE/quick-dns-budget" || return 1
            log_event '用户恢复自动修复并重置熔断'
            printf '%s\n' '自动恢复已启用，熔断已重置。';;
        update)
            [ "$#" = 1 ] && [ -f "$1" ] && [ -r "$1" ] ||
                { printf '%s\n' '用法 liveguard update /tmp/upgrade.sh' >&2; return 2; }
            if ! grep -Eq "^RELEASE='[0-9]+\.[0-9]+\.[0-9]+'$" "$1" ||
               ! grep -Eq "^MODE_DEFAULT='(upgrade|install)'$" "$1"; then
                printf '%s\n' '请选择 LiveGuard 发行目录内的离线升级脚本。' >&2
                return 2
            fi
            exec /bin/sh "$1" --upgrade;;
        uninstall) uninstall;;
        *) printf '%s\n' '未知命令，请执行 liveguard help。' >&2; return 2;;
    esac
}
main "$@"
