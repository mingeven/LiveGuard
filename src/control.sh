state_init() {
    umask 077
    private_directory "$STATE"
}
write_state() {
    local name="$1" temp
    shift
    temp=$(mktemp "$STATE/.write.XXXXXX") || return 1
    if printf '%s\n' "$@" > "$temp" && mv -f "$temp" "$STATE/$name"; then return 0; fi
    rm -f "$temp"
    return 1
}
log_event() {
    local message bytes text
    if have flock; then
        exec 7>>"$STATE/log.lock" || return
        flock -n 7 || { exec 7>&-; return; }
    fi
    message=$*
    # 日志仅包含经过选择的字段。两代各限 125000 字节。
    text=$(printf '%s\n' "$message" | tr '\n' ' ' | cut -b 1-1800)
    bytes=0
    [ ! -f "$STATE/events.log" ] || bytes=$(wc -c < "$STATE/events.log")
    if [ "$bytes" -ge 123100 ]; then
        mv -f "$STATE/events.log" "$STATE/events.log.1" || { exec 7>&-; return; }
    fi
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S %z')" "$text" >> "$STATE/events.log"
    exec 7>&-
}
repair_lock() {
    if ! have flock; then
        printf '%s\n' '无 flock，仅诊断。' >&2
        return 1
    fi
    exec 9>>"$STATE/operate.lock" || return 1
    if ! flock -n 9; then
        exec 9>&-
        printf '%s\n' '已有恢复或维护任务。' >&2
        return 1
    fi
}
is_running() {
    local p start
    [ -r "$STATE/daemon" ] || return 1
    read -r p start < "$STATE/daemon" || return 1
    case "$p:$start" in :*|*:|*[!0-9:]*) return 1;; esac
    [ "$(stat_start "$p")" = "$start" ] &&
        tr '\000' '\n' < "$FS/proc/$p/cmdline" 2>/dev/null | awk '
            /(^|\/)liveguard$/ {file=1}
            $0=="daemon" {mode=1}
            END {exit !(file && mode)}'
}
daemon_process_count() {
    local p pid parent
    for p in "$FS"/proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        if tr '\000' '\n' 2>/dev/null < "$p" | awk '
            $0=="/usr/sbin/liveguard" && NR<=2 {pos=NR}
            $0=="daemon" && pos && NR==pos+1 {hit=1}
            NR>=3 {exit}
            END {exit !hit}'; then
            pid=${p%/cmdline}; pid=${pid##*/}
            parent=$(awk '$1=="PPid:" {print $2; exit}' "${p%/cmdline}/status" 2>/dev/null)
            printf '%s %s\n' "$pid" "${parent:-?}"
        fi
    done | awk '{parents[$1]=$2} END {
        for(pid in parents) if (!(parents[pid] in parents)) n++
        print n+0
    }'
}
procd_unregistered() {
    local result
    have ubus || return 1
    result=$(ubus -t 2 call service list '{"name":"liveguard"}' 2>/dev/null) || return 1
    empty_service "$result"
}
owned_or_absent() {
    [ ! -L "$1" ] && { [ ! -e "$1" ] || { [ -f "$1" ] && grep -Fqx "$2" "$1"; }; }
}
paused_path_owned() { owned_or_absent "$PAUSED" 'LiveGuard pause'; }
native_restart_ready() {
    local script="$FS/etc/init.d/passwall"
    [ "$profile" = global ] && [ -x "$script" ] &&
        grep -Eq '^restart[[:space:]]*\(\)' "$script" &&
        grep -Fq 'APP_FILE=${APP_PATH}/app.sh' "$script" &&
        grep -Fq '"$APP_FILE" stop' "$script" && grep -Fq '"$APP_FILE" start' "$script"
}
auto_restart_allowed() {
    [ "$auto_restart" = 1 ] && [ ! -e "$PAUSED" ] && [ -r "$CONFIG" ] &&
        awk -F= '$1=="auto_restart" && $2 ~ /^[01]$/ && NF==2 {enabled=$2} END {exit enabled!=1}' "$CONFIG"
}
restart_evidence() {
    local ip dst old_ips
    [ "$issue" = runtime_drift ] && [ -n "$local_ips" ] &&
        [ -z "$host_ips$matches" ] && native_restart_ready || return 1
    if is_ip "$run_host"; then old_ips=$run_host
    else old_ips=$(query_a "$run_host" "$resolver"); fi
    for dst in $actual; do
        ip=${dst%:*}
        if [ "${dst##*:}" = "$run_port" ] && has_word "$old_ips" "$ip"; then
            printf '%s\n' "$dst"
            return 0
        fi
    done
    return 1
}
refresh_dns() {
    local cand p s bin done=0 failed=0
    local targets
    targets=$(dnsmasq_targets)
    for cand in $targets; do
        p=${cand%:*} s=${cand#*:}
        [ "$(stat_start "$p")" = "$s" ] || continue
        bin=$(readlink "$FS/proc/$p/exe" 2>/dev/null) || continue
        [ "${bin##*/}" = dnsmasq ] || continue
        if kill -HUP "$p" 2>/dev/null; then
            printf '已通知 dnsmasq PID %s。\n' "$p"
            done=$((done + 1))
        else
            failed=1
        fi
    done
    if [ "$done" = 0 ]; then
        printf '%s\n' '无可安全刷新 DNS。'
        return 1
    fi
    [ "$failed" = 0 ] || return 1
    case "$dns_seen $run_dns" in
        *smartdns*|*chinadns-ng*|*内核DNS*|*xray-DNS*|*sing-box-DNS*|*mosdns*|*unbound*|*AdGuardHome*)
            printf '%s\n' '存在其他 DNS 组件，仅刷新已确认的 dnsmasq。';;
    esac
}
expire_local() {
    # .write 文件是当前目录中的本项目原子写入中间文件。
    # monitor 可能同时写入，时间窗只挑选已过期残留。
    find "$STATE" -maxdepth 1 -type f -name '.write.*' -mmin +10 -exec rm -f {} \; >/dev/null 2>&1 || :
}
plan() {
    printf '当前判断 %s\n' "$reason"
    if ! can_repair; then
        printf '%s\n' '仅记录。DNS 刷新：liveguard refresh。'
    fi
    if [ "$issue" = dns_fault ]; then
        printf '一级 在 dnsmasq 实例 %s 刷新并复查。\n' "$dns_targets"
    else
        printf '%s\n' '一级 跳过 DNS 刷新。'
    fi
    printf '%s\n' '二级 清理本项目过期临时文件并复查。'
    printf '%s\n' '三级 旧连接只读归因；另有专用快速重连。'
    if [ "$issue" = runtime_drift ] && native_restart_ready; then
        printf '%s\n' '四级 旧入口及新入口可达经复核后原生重启，可能中断全部代理。'
        printf '自动重启 %s，手动需确认。\n' "$auto_restart"
    else
        printf '%s\n' '四级 缺少原生重启证据。'
    fi
}
recovery_check() {
    inspect verify
    printf '复查 %s。\n' "$reason"
}
run_recovery() {
    local mode="$1" begin previous probe address answer= old_socket final_socket rc=0 restart_sent=否
    begin=$(clock_s)
    previous=$(anomaly_key)
    log_event "恢复开始 模式=$mode 首见=${incident_first:-未记录}s 修复开始=${begin}s $(log_snapshot)"
    if [ "$issue" = dns_fault ]; then
        refresh_dns
        log_event "一级DNS刷新返回 $?"
        recovery_check
        if [ "$previous" != "$(anomaly_key)" ]; then
            recovery_result "$begin"
            return
        fi
    fi
    expire_local
    recovery_check
    log_event '二级复查完成；三级仅记录历史入口证据'
    if [ "$previous" = "$(anomaly_key)" ] &&
       { [ "$mode" = manual ] || auto_restart_allowed; } &&
       old_socket=$(restart_evidence); then
        probe=$(probe_port "$local_ips" "$port")
        printf '新入口端口探测 %s。\n' "$probe"
        case "$probe" in
            '可达 '*)
                address=${probe#可达 }
                address=${address%:*}
                if [ "$mode" = manual ]; then
                    if [ -t 0 ]; then
                        printf '%s\n' '可能中断全部 PassWall 连接。输入 RESTART 执行。'
                        IFS= read -r answer
                    fi
                    if [ "$answer" != RESTART ]; then
                        printf '%s\n' '已结束恢复，未重启 PassWall。'
                        log_event '四级未获得手动确认'
                        recovery_result "$begin"
                        return
                    fi
                fi
                # 端口探测及人工确认后重新读取现场，避免套用旧结论。
                inspect verify
                if [ "$previous" = "$(anomaly_key)" ] && has_word "$local_ips" "$address" &&
                   final_socket=$(restart_evidence) && [ "$final_socket" = "$old_socket" ] &&
                   { [ "$mode" != manual ] || [ "$(probe_port "$address" "$port")" = "可达 $address:$port" ]; } &&
                   [ "$(stat_start "$core_pid")" = "$core_start" ] &&
                   { [ "$mode" = manual ] || auto_restart_allowed; }; then
                    log_event "四级开始 PassWall 原生 restart 旧连接=$old_socket 已探测新入口=$address:$port"
                    printf '%s\n' '正在调用 PassWall 原生重启。'
                    restart_sent=是
                    "$FS/etc/init.d/passwall" restart 8>&- 9>&- >/dev/null 2>&1 || rc=$?
                    log_event "原生 restart 返回 $rc"
                    sleep 5
                    recovery_check
                else
                    log_event '四级跳过 复查时入口、进程或用户设置已变化'
                fi;;
        esac
    elif [ "$issue" = runtime_drift ]; then
        log_event '原生重启条件未满足'
    fi
    recovery_result "$begin"
}

recovery_result() {
    local elapsed end
    end=$(clock_s)
    elapsed=$((end - $1))
    log_event "恢复结束 耗时=${elapsed}s 代理重启=${restart_sent:-否} 连接处理=否 $(log_snapshot)"
    write_state last-repair "最近恢复 耗时 ${elapsed}s｜复查 $reason｜调用重启 ${restart_sent:-否}｜续播耗时未知" || :
    case "$issue" in
        none) printf '%s\n' '已看到当前入口的可归属 IPv4 TCP。'; return 0;;
        unverified) printf '%s\n' '配置一致，待 TCP 验证入口。'; return 0;;
        *) printf '仍待确认 %s。\n' "$reason"; return 1;;
    esac
}

load_budget() {
    budget_key= budget_hits=0 budget_at=0
    if [ -r "$STATE/budget" ]; then
        { IFS= read -r budget_key && IFS= read -r budget_hits && IFS= read -r budget_at; } < "$STATE/budget" || :
    fi
    case "$budget_hits:$budget_at" in :*|*:|*[!0-9:]*) budget_hits=0 budget_at=0;; esac
}
auto_step() {
    local key="$1"
    repair_lock || return 0
    if [ -e "$PAUSED" ] || [ -d "$LIFECYCLE" ]; then exec 9>&-; return 0; fi
    load_budget
    if [ "$budget_hits" -ge "$incident_limit" ] ||
       { [ "$budget_hits" -gt 0 ] && [ "$((now - budget_at))" -lt "$cooldown" ]; }; then
        exec 9>&-
        return 0
    fi
    # 在锁内确认配置和采样对象仍为同一次故障。
    inspect verify
    if [ "$key" = "$(anomaly_key)" ] && can_repair; then
        budget_hits=$((budget_hits + 1))
        write_state budget "$key" "$budget_hits" "$now" || { exec 9>&-; return 0; }
        run_recovery auto >/dev/null 2>&1 || :
        write_state budget "$key" "$budget_hits" "$(clock_s)" || :
        if [ "$budget_hits" -ge "$incident_limit" ]; then
            log_event '自动恢复次数已达上限；核查后用 liveguard resume。'
        fi
    fi
    exec 9>&-
}


