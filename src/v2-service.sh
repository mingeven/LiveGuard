# A timed child owns one complete sample. The supervisor holds no proxy authority.
tick() {
    local part
    collect > "$STATE/sample" || return 1
    if [ -s "$STATE/memory" ] && [ -s "$STATE/decision" ] && awk 'NR==1{t=$2;g=$3;p=$8 "/" $9} $1=="P"{prev[$2]=$3} END{exit !(t==prev["t"] && g==prev["gen"] && p==prev["core"])}' "$STATE/sample" "$STATE/memory"; then
        read -r interval old plan rest < "$STATE/decision" || return 1
        write_state decision "1 $old none $rest"
        return
    fi
    : > "$STATE/changes"
    set -- "$STATE/sample"
    for part in memory receipt probe2; do
        [ ! -s "$STATE/$part" ] || set -- "$@" "$STATE/$part"
    done
    decide "$@" > "$STATE/memory.tmp" || return 1
    for part in memory view decision; do
        mv -f "$STATE/$part.tmp" "$STATE/$part" || return 1
    done
    if [ -s "$STATE/changes" ]; then log_event "$(cat "$STATE/changes")"; fi
    write_state last-sample "$(clock_s)"
}
# The peer only checks this supervisor and never starts or repairs PassWall.
sentinel() {
    local owner="$1" born="$2" heartbeat
    while sleep 6; do
        [ "$(stat_start "$owner")" = "$born" ] || return
        if ! read -r heartbeat < "$STATE/beat" || [ "$(($(clock_s)-heartbeat))" -gt 30 ]; then
            if [ "$(stat_start "$owner")" = "$born" ] && is_running; then
                log_event '心跳超时，退出守护等待procd拉起'
                kill -KILL "$owner"
            fi
            return
        fi
    done
}
job_done() {
    [ -z "$1" ] || ! kill -0 "$1" 2>/dev/null
}
daemon() {
    local born now watch due=0 scan=0 faults=0 dns_job= test_job= repair_job= interval fault plan at gen rest last_attempt=0
    local next_dns=0 next_test=0 previous= sleep_for code
    if have flock; then
        exec 8>>"$STATE/daemon.lock" || return 1
        flock -n 8 || return 1
    elif is_running; then return 1; fi
    born=$(stat_start "$$") || return 1
    write_state schedule "$$ $born $VERSION 2 10 5 15 32 0" || return 1
    write_state daemon "$$ $born" || return 1
    write_state beat "$(clock_s)" || return 1
    sentinel "$$" "$born" 8>&- &
    watch=$!
    trap 'kill "$watch" 2>/dev/null; exit 0' TERM INT HUP
    while kill -0 "$watch" 2>/dev/null; do
        now=$(clock_s) || break
        write_state beat "$now" || break
        if [ -n "$repair_job" ] && job_done "$repair_job"; then
            wait "$repair_job"; code=$?
            if [ "$code" -gt 1 ]; then
                log_event "恢复进程超时或异常退出 code=$code"
                if [ -s "$STATE/receipt" ]; then
                    write_state receipt "$(awk '$5=="started" {$5="timeout"} {print}' "$STATE/receipt")"
                fi
            fi
            repair_job=; next_dns=0
        fi
        if [ "$now" -ge "$next_dns" ] && [ -s "$STATE/map2" ] && job_done "$dns_job"; then
            timeout -s KILL 6 /bin/sh "$0" internal-dns 8>&- >/dev/null 2>&1 &
            dns_job=$!
            next_dns=$((now+5))
        fi
        if ! timeout -s KILL 8 /bin/sh "$0" internal-sample 8>&- >/dev/null 2>&1 ||
           ! read -r interval fault plan at gen rest < "$STATE/decision"; then
            faults=$((faults+1))
            log_event "采样超时或失败 $faults"
            [ "$faults" -lt 3 ] || break
            sleep 2
            continue
        fi
        faults=0
        if [ "$previous" = "" ]; then
            write_state cycle "$$ $born $watch" || break
        fi
        if [ "$previous" != "$gen" ]; then
            previous=$gen; interval=2; next_dns=0
            if job_done "$dns_job"; then
                timeout -s KILL 6 /bin/sh "$0" internal-dns 8>&- >/dev/null 2>&1 &
                dns_job=$!
                next_dns=$((now+5))
            fi
        fi
        if [ "$plan" != none ] && [ -z "$repair_job" ] && [ "$((now-last_attempt))" -ge 3 ]; then
            write_state request "$(cat "$STATE/decision")" || break
            last_attempt=$now
            timeout -s KILL 32 /bin/sh "$0" internal-repair 8>&- >/dev/null 2>&1 &
            repair_job=$!
        fi
        if [ "$fault" != none ] && [ "$fault" != ipv6 ] && [ "$fault" != wan ] && [ "$fault" != pressure ] && [ ! -e "$PAUSED" ] && [ "$now" -ge "$next_test" ] && job_done "$test_job"; then
            timeout -s KILL 10 /bin/sh "$0" internal-test 8>&- >/dev/null 2>&1 &
            test_job=$!
            next_test=$((now+20))
        fi
        sleep_for=$((now+interval-$(clock_s)))
        [ "$sleep_for" -gt 0 ] || sleep_for=1
        sleep "$sleep_for"
    done
    kill "$watch" 2>/dev/null || :
    return 1
}
show_status() {
    local heartbeat=0 valid=0 now
    now=$(clock_s)
    if is_running; then echo '监控运行中。'; else echo '监控进程未核实。'; fi
    if "$INIT" enabled >/dev/null 2>&1; then echo '开机自启动已启用。'; fi
    [ ! -s "$STATE/beat" ] || read -r heartbeat < "$STATE/beat"
    [ ! -s "$STATE/last-sample" ] || read -r valid < "$STATE/last-sample"
    echo "周期 活跃=$active_s 空闲=$idle_s 强化=$burst_s 严重比例=$drop_pct%"
    echo "心跳=$heartbeat 采样完成=$valid 当前启动秒=$now"
    if [ "$heartbeat" = 0 ] || [ "$valid" = 0 ] || [ "$((now-valid))" -gt 20 ]; then echo '采样未就绪或过期'; fi
    [ ! -e "$PAUSED" ] || echo '人工暂停'
    if observing "$now"; then echo '安装观察期，仅监控'; fi
    echo "业务恢复授权=$business_repair 定向重连=$tcp_reconnect 入口对照=${switch_dns:-未设置} 终端=${reconnect_client:-未指定}"
    [ ! -s "$STATE/view" ] || cat "$STATE/view"
    [ ! -s "$STATE/map2" ] || awk '{print "入口域名=" $9 " 运行配置=" $11 ":" $12 " LAN=" $14 " WAN=" $15}' "$STATE/map2"
    [ ! -s "$STATE/receipt" ] || awk '{print "最近动作",$4,$5,"启动秒",$3,"故障",$8}' "$STATE/receipt"
    echo '直播客户端状态未知，入口确认只到对端'
}
self_check() {
    local item digest rc=0 now heartbeat reply
    known_service && [ -f "$CONFIG" ] && owned_or_absent "$CONFIG" '# LiveGuard owned configuration' &&
        paused_path_owned && [ "$(daemon_process_count)" = 1 ] && is_running && "$INIT" enabled >/dev/null 2>&1 || rc=1
    for item in "$INIT" "$FS/usr/sbin/liveguard"; do
        /bin/sh -n "$item" && snapshot_digest < "$item" || rc=1
    done
    now=$(clock_s)
    for item in beat last-sample; do
        read -r heartbeat < "$STATE/$item" && [ "$((now-heartbeat))" -le 20 ] || rc=1
    done
    echo "超时保护 $LG_TIMER"
    for item in conntrack iptables-save timeout ubus uci jsonfilter flock ss nft curl; do
        if have "$item"; then echo "$item 存在"; else echo "$item 受限"; fi
    done
    firewall_audit
    echo "防火墙 $firewall_summary"
    grep '^DISTRIB_RELEASE=' "$FS/etc/openwrt_release" 2>/dev/null
    if have opkg; then timeout 2 opkg status luci-app-passwall | grep '^Version:'
    elif have apk; then timeout 2 apk info -v luci-app-passwall; fi
    if have ip; then timeout 2 ip -4 route show default; fi
    echo "UDP接管摘要 $(udp_rules || echo 未核实)"
    echo "应用脚本摘要 $(application_id || echo 未核实)"
    echo "独立防护摘要 $(guard_id || echo 未核实)"
    reply=$(maintenance_audit "$$" /usr/sbin/liveguard)
    audit_print "$reply"
    if audit_blocked "$reply"; then rc=1; fi
    if [ "$rc" = 0 ]; then echo '守护自检通过'; else echo '守护完整性或心跳异常'; fi
    return "$rc"
}
main() {
    local cmd="${1:-help}"
    case "$cmd" in
        version) echo "LiveGuard V$VERSION 测试版";return;;
        help|--help) echo 'liveguard status | report | business | path | results | observe | auto | diagnose | check | upgrade [版本] | rollback | start | stop | restart | probe | pause | resume | update 文件 | uninstall';return;;
    esac
    [ "$(id -u)" = 0 ] || return 1
    case "$cmd" in
        internal-ready) is_running; return;;
        internal-stopped) procd_unregistered; return;;
        internal-process-count) daemon_process_count; return;;
        internal-conflicts) maintenance_audit "$2" "$3";return;;
    esac
    state_init || return 1
    case "$cmd" in
        internal-event) write_state event "$(clock_s) $$";return;;
        check|upgrade) online "$@";return;;
        start|stop|restart)
            [ ! -e "$LIFECYCLE" ] && owned_or_absent "$INIT" '# LiveGuard owned service' && "$INIT" "$cmd";return;;
        rollback)
            b=$FS/etc/.lg20.previous
            [ ! -L "$b" ] && cd "$b" && [ "$(stat -c %u:%a .)" = 0:700 ] &&
            sha256sum -c sums && exec sh ./restore
            echo 无有效备份;return 1;;
        uninstall) case "$2" in ''|--keep) uninstall "$2";;*)return 2;;esac;return;;
        update) [ "$#" = 2 ] && [ -f "$2" ] && grep -qx "MODE_DEFAULT='upgrade'" "$2" || return 2
            exec /bin/sh "$2" --upgrade;;
        report|logs|results)
            for name in events.log.1 events.log; do [ ! -s "$STATE/$name" ] || tail -n 30 "$STATE/$name"; done
            [ ! -s "$STATE/view" ] || cat "$STATE/view"; return;;
        observe|auto)
            repair_lock && [ ! -d "$LIFECYCLE" ] && [ ! -L "$CONFIG" ] &&
                owned_or_absent "$CONFIG" '# LiveGuard owned configuration' || return 1
            flag=0
            [ "$cmd" != auto ] || flag=1
            tmp=$(mktemp "$FS/etc/.liveguard.XXXXXX") || return 1
            awk -v on="$flag" '!/^business_repair=/{print} END{print "business_repair=" on}' "$CONFIG" > "$tmp" &&
                mv -f "$tmp" "$CONFIG" || { rm -f "$tmp";return 1; }
            log_event "管理员 $cmd"
            echo "$cmd 完成，暂停状态不变";return;;
        pause|resume)
            repair_lock && paused_path_owned && [ ! -d "$LIFECYCLE" ] || return 1
            if [ "$cmd" = pause ]; then echo 'LiveGuard pause' > "$PAUSED" || return 1
            else rm -f "$PAUSED" || return 1; fi
            write_state event "$(clock_s) $$"
            log_event "人工维护 $cmd"
            echo "$cmd 完成";return;;
    esac
    settings
    case "$cmd" in
        daemon) daemon;;
        internal-sample) tick;;
        internal-dns) resolve_job;;
        internal-repair) repair;;
        internal-test) diagnose;;
        status|business|path) echo "LiveGuard V$VERSION 测试版";show_status;;
        diagnose|selftest) show_status;self_check;;
        probe) diagnose && cat "$STATE/probe2";;
        *) return 2;;
    esac
}
main "$@"
