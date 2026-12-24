# Opt-in fast DNS observation and targeted IPv4 upstream TCP recovery.
quick_status() { write_state quick-status "快速恢复 $*" || :; }

quick_key() {
    [ "$enabled" = 1 ] && [ "$profile" = global ] && [ "$main_runtime" = 1 ] &&
        [ -z "$complex$runtime_complex" ] && [ -n "$core_start" ] &&
        [ "$run_node" = "$desired" ] && [ "$run_port" = "$port" ] &&
        [ -n "$run_host" ] && valid_host "$entry" && valid_port "$port" || return 1
    printf '%s\n' "$runtime_cache_key/$desired/$entry/$port/$run_host/$switch_dns" | snapshot_digest
}

quick_permitted() {
    local at
    at=$(clock_s)
    [ -n "$at" ] && [ "$at" -ge "$ready_at" ] && ! observing "$at" &&
        [ ! -e "$PAUSED" ] && [ ! -d "$LIFECYCLE" ]
}

quick_peer() {
    is_ip "$1" || return 1
    case "$1" in 0.*|127.*|169.254.*|255.*) return 1;; esac
    [ "${1%%.*}" -lt 224 ]
}

quick_rows() {
    remote_tcp detail | awk -v dst="$1:$port" '$1==dst'
}

# ss operates on the exact IPv4 local/remote tuple, in the same network namespace.
# Recheck inode and process identity. Never fall back to an address-only selector.
quick_ss() {
    local dst="$1" inode="$2" src="$3" rows
    have ss && have timeout || return 2
    quick_peer "${dst%:*}" && valid_port "${dst##*:}" &&
        is_ip "${src%:*}" && valid_port "${src##*:}" || return 1
    case "$inode" in ''|*[!0-9]*) return 1;; esac
    [ "$inode" != 0 ] && quick_namespace || return 1
    rows=$(timeout 2 ss -4 -H -n -t -e -i -O state established src "$src" and dst "$dst" 2>/dev/null) || return 2
    # ss -4 may omit AF_INET6 sockets carrying only mapped IPv4. Reconfirm
    # the exact owned socket in tcp6 and use proc evidence/nft, never ss -6.
    if [ -z "$rows" ] && remote_tcp mapped | awk -v d="$dst" -v i="$inode" -v s="$src" '
        $1==d && $2==i && $3==s {n++} END{exit n!=1}'; then return 2; fi
    # One line with both endpoints, the expected inode and acknowledged/received counters.
    printf '%s\n' "$rows" | awk -v src="$src" -v dst="$dst" -v ino="$inode" '
        NF {
            n++; a=b=c=0; ack=rx=""
            for(i=1;i<=NF;i++) {
                if($i==src) a=1
                if($i==dst) b=1
                if($i=="ino:" ino) c=1
                if($i ~ /^bytes_acked:[0-9]+$/) ack=substr($i,13)
                if($i ~ /^bytes_received:[0-9]+$/) rx=substr($i,16)
            }
            if(a && b && c) {ok=1; result=ack " " (rx==""?"0":rx); info=(ack!="")}
        }
        END {if(n!=1 || !ok) exit 1; if(!info) exit 2; print result}'
}

quick_stalled_row() {
    quick_rows "$1" | awk '$4>0 && $5==1 && $6>0 {print; exit}'
}

# A different socket must actually progress after a reset before another is allowed.
quick_followup() {
    local key="$1" saved target excluded row dst inode src tx timer rto counters id old_id= previous= scope old_pid old_start
    [ -r "$STATE/quick-pending" ] || return 1
    { IFS= read -r saved && IFS= read -r target && IFS= read -r excluded; } < "$STATE/quick-pending" || return 0
    if [ "$saved" != "$key" ]; then
        if [ -r "$STATE/quick-respawn" ]; then
            { IFS= read -r scope && read -r old_pid old_start; } < "$STATE/quick-respawn" || return 0
            if [ "$core_pid" != "$old_pid" ] && [ "$(stat_start "$old_pid")" != "$old_start" ] &&
                [ "$scope" = "$(quick_scope)" ] && quick_supervised; then
                write_state quick-pending "$key" "$target" "$excluded" || return 0
                rm -f "$STATE/quick-respawn" || return 0
            else quick_status '待验核心重生。'; return 0; fi
        else quick_status '待验：代理已变。'; return 0; fi
    fi
    row=$(quick_rows "$target" | awk -v excluded="$excluded" '
        BEGIN {n=split(excluded,a," "); for(i=1;i<=n;i++) old[a[i]]=1}
        !($2 in old) {print; exit}')
    [ -n "$row" ] || return 0
    read -r dst inode src tx timer rto <<EOF_ROW
$row
EOF_ROW
    counters=$(quick_measure "$dst" "$inode" "$src" "$tx") || return 0
    id="$inode/$src/$dst"
    if [ -r "$STATE/quick-progress" ]; then read -r old_id previous < "$STATE/quick-progress" || :; fi
    if [ "$old_id" = "$id" ] && [ -n "$previous" ]; then
        if awk -v a="$counters" -v b="$previous" -v rto="$rto" 'BEGIN {
            split(a,x," "); split(b,y," ")
            exit !(x[1]==y[1] && ((x[1]=="ss" && x[2]+0>y[2]+0) ||
                   (x[1]=="proc" && rto==0 && x[2]+0<y[2]+0)))
        }'; then
            rm -f "$STATE/quick-pending" "$STATE/quick-progress" "$STATE/quick-respawn" || return 0
            if [ "${counters%% *}" = ss ]; then
                quick_status '新 TCP 确认字节增长，续播未知。'
                log_event '新连接确认字节增长'
            else
                quick_status '新 TCP 队列下降/RTO=0，续播未知。'
                log_event '新连接队列下降'
            fi
            return 1
        fi
    fi
    write_state quick-progress "$id $counters" || :
    return 0
}

quick_reset() {
    local dst="$1" inode="$2" src="$3" expect="$4" fresh closed result ss_attempted=0
    quick_permitted && [ "$tcp_reconnect" = 1 ] || return 2
    fresh=$(quick_fresh "$dst" "$inode" "$src" "$expect") || return 2
    if [ "${fresh%% *}" = ss ] && quick_ss_killable; then
        quick_fresh "$dst" "$inode" "$src" "$expect" >/dev/null || return 2
        write_state quick-method ss || return 2
        ss_attempted=1
        closed=$(timeout 3 ss -4 -H -n -t -e -K state established src "$src" and dst "$dst" 2>/dev/null) || return 1
        if [ -n "$closed" ]; then quick_gone "$dst" "$inode" "$src" || return 1; return 0; fi
        # Linux may silently skip unsupported SOCK_DESTROY. Only descend when the
        # very same old established socket is still present with unchanged counters.
        [ "$(quick_fresh "$dst" "$inode" "$src" "$expect")" = "$fresh" ] || return 1
        log_event 'ss 未生效，旧连接不变，查备用'
    fi
    local method
    for method in quick_clash quick_nft_reset quick_core_reset; do
        result=0
        "$method" "$dst" "$inode" "$src" "$expect" || result=$?
        [ "$result" = 2 ] || return "$result"
    done
    [ "$ss_attempted" = 0 ] && return 2
    return 1
}

quick_execute() (
    local mode="$1" key="$2" old="$3" target="$4" stalled="$5" counters="$6"
    local at last=0 count=0 saved= budget_key= attempt_key= rows excluded row dst inode src tx timer rto closed=0 attempted=0 reserved=0 result
    repair_lock || return
    options
    quick_permitted || return
    inspect verify
    [ "$(quick_key)" = "$key" ] || return
    [ -z "$host_ips" ] || { quick_status '静态 hosts 存在，保留。'; return; }
    # Conflicts are checked again before an action, rather than trusting the periodic report.
    if audit_blocked "$(maintenance_audit "$$" /usr/sbin/liveguard)"; then
        quick_status '并行维护风险，止步。'; return
    fi
    at=$(clock_s)
    if [ "$mode" = dns ]; then
        quick_peer "$switch_dns" && [ "$switch_dns" != "$resolver" ] &&
            [ "$(query_a "$entry" "$switch_dns")" = "$target" ] || return
        if [ "$local_ips" != "$target" ]; then
            [ -z "$local_ips" ] || quick_peer "$local_ips" || { quick_status '本机多 A。'; return; }
            budget_key="$key/$old/$target"
            if [ -r "$STATE/quick-dns-budget" ]; then
                read -r saved last count < "$STATE/quick-dns-budget" || :
            fi
            if [ "$saved" != "$budget_key" ]; then last=0 count=0; fi
            case "$last:$count" in *[!0-9:]*|:*|*:) return;; esac
            [ "$count" -lt 2 ] && { [ "$last" = 0 ] || [ "$((at-last))" -ge "$dns_cooldown" ]; } || return
            [ -n "$(dnsmasq_targets)" ] || { quick_status '旧 A，无可核实 DNS 实例。'; return; }
            write_state quick-dns-budget "$budget_key $at $((count+1))" || return
            refresh_dns >/dev/null || { quick_status 'DNS 刷新失败。'; return; }
            write_state last-dns "$(date '+%Y-%m-%d %H:%M:%S %z')" || :
            local_ips=$(query_a "$entry" "$resolver")
            [ "$local_ips" = "$target" ] || { quick_status '刷新后 A 仍旧。'; return; }
            log_event "A 收敛 $target"
        fi
        quick_status "A 已确认 $target，待 TCP。"
    fi
    [ "$tcp_reconnect" = 1 ] || return
    [ "$run_tcp" = 1 ] && [ "$run_host" = "$entry" ] || {
        quick_status '固定 IP/非 TCP/未知传输，止步。'; return; }
    [ "$local_ips" = "$target" ] || return
    [ ! -e "$STATE/quick-pending" ] || return
    last=0
    if [ -r "$STATE/quick-cooldown" ]; then read -r last < "$STATE/quick-cooldown" || return; fi
    case "$last" in ''|*[!0-9]*) return;; esac
    [ "$last" = 0 ] || [ "$((at-last))" -ge "$cooldown" ] || return
    attempt_key="$mode/$key/$old/$target"
    if [ -r "$STATE/quick-attempt" ]; then
        read -r saved last < "$STATE/quick-attempt" || return
        case "$last" in ''|*[!0-9]*) return;; esac
        [ "$saved" != "$attempt_key" ] || [ "$((at-last))" -ge 30 ] || return
    fi
    write_state quick-attempt "$attempt_key $at" || return
    rows=$(quick_rows "$old")
    [ -n "$rows" ] || return
    if [ "$mode" = stall ]; then
        rows=$(printf '%s\n' "$rows" | awk -v s="$stalled" '$1" "$2" "$3==s && $4>0 && $5==1 && $6>0')
        [ -n "$rows" ] || return
    fi
    # A handshake is a reachability clue. It cannot certify the proxy protocol or LIVE Studio.
    [ "$(probe_port "$target" "$port")" = "可达 $target:$port" ] || { quick_status '入口未证实可达。'; return; }
    if [ "$mode" = stall ]; then
        [ "$(probe_port "$target" "$port")" = "可达 $target:$port" ] || return
    fi
    options
    inspect verify
    quick_permitted && [ "$(quick_key)" = "$key" ] && [ "$tcp_reconnect" = 1 ] &&
        [ "$local_ips" = "$target" ] && [ -z "$host_ips" ] && [ "$run_tcp" = 1 ] || return
    excluded=$(quick_rows "$target" | awk '{printf "%s%s",sep,$2; sep=" "}')
    # Limit one transaction to four exact old sockets (one for a stall). No broad resets.
    [ "$(printf '%s\n' "$rows" | awk 'NF{n++} END{print n+0}')" -le 4 ] ||
        { quick_status '旧连接超限，保留。'; return; }
    while read -r dst inode src tx timer rto; do
        [ -n "$inode" ] || continue
        if [ "$reserved" = 0 ]; then
            write_state quick-cooldown "$(clock_s)" || return
            write_state quick-pending "$key" "$target" "$excluded" || return
            rm -f "$STATE/quick-progress" "$STATE/quick-respawn" "$STATE/quick-method" || return
            reserved=1
        fi
        result=0
        quick_reset "$dst" "$inode" "$src" "$counters" || result=$?
        [ "$result" != 2 ] || continue
        attempted=$((attempted+1))
        [ "$result" = 0 ] || break
        closed=$((closed+1))
    done <<EOF_ROWS
$rows
EOF_ROWS
    if [ "$attempted" -gt 0 ]; then
        quick_status "方式 $(cat "$STATE/quick-method" 2>/dev/null) 尝试 $attempted，旧连接消失 $closed；待进展。"
        log_event "重连 类型=$mode 次数=$attempted 旧连接消失=$closed 目标=$target:$port"
    else
        [ "$reserved" = 0 ] || rm -f "$STATE/quick-pending" "$STATE/quick-cooldown"
        quick_status '缺少可用关闭方式或证据变化。'
    fi
)

quick_dns_tick() {
    local key="$1" answer old_rows saved= base= candidate= hits=0 last=0
    [ -n "$switch_dns" ] && ! is_ip "$entry" || return 1
    if ! quick_peer "$switch_dns" || [ "$switch_dns" = "$resolver" ]; then
        quick_status 'DNS 对照无效。'; return 1
    fi
    if [ -r "$STATE/quick-dns" ]; then
        read -r saved base candidate hits last < "$STATE/quick-dns" || :
    fi
    if [ "$saved" != "$key" ]; then base=- candidate=- hits=0 last=0; fi
    case "$hits:$last" in *[!0-9:]*|:*|*:) return 0;; esac
    [ "$((now-last))" -ge 5 ] || return 0
    answer=$(query_a "$entry" "$switch_dns")
    if ! quick_peer "$answer"; then
        write_state quick-dns "$key $base - 0 $now" || :
        quick_status '对照失败/多 A。'
        # A previously confirmed, unchanged local target may still suffer a TCP stall.
        if [ "$base" = "$local_ips" ]; then return 1; fi
        return 0
    fi
    if [ "$candidate" = "$answer" ] && [ "$((now-last))" -le 15 ]; then hits=2
    else hits=1; fi
    candidate=$answer
    if [ "$hits" = 2 ]; then
        if [ "$base" = - ] && [ "$local_ips" = "$answer" ]; then
            base=$answer
        elif [ "$base" != - ] && [ "$base" != "$answer" ]; then
            old_rows=$(quick_rows "$base")
            if [ -z "$old_rows" ] && [ "$local_ips" = "$answer" ]; then
                if [ -n "$(quick_rows "$answer")" ]; then base=$answer; fi
            else
                write_state quick-dns "$key $base $candidate $hits $now" || return 0
                if [ "$local_ips" = "$answer" ] && [ -e "$STATE/quick-pending" ]; then return 0; fi
                quick_execute dns "$key" "$base" "$answer" '' ''
                return 0
            fi
        fi
    fi
    write_state quick-dns "$key $base $candidate $hits $now" || :
    [ "$base" != "$answer" ] || [ "$hits" != 2 ]
}

quick_stall_tick() {
    local key="$1" target="$local_ips" row dst inode src tx timer rto counters id
    local saved= previous= at=0 first=0 hits=0 initial=0 last_rto=0
    [ "$tcp_reconnect" = 1 ] && [ "$run_tcp" = 1 ] && [ "$run_host" = "$entry" ] &&
        quick_peer "$target" && [ -z "$host_ips" ] || return
    row=$(quick_stalled_row "$target")
    if [ -z "$row" ]; then rm -f "$STATE/quick-stall"; return; fi
    read -r dst inode src tx timer rto <<EOF_STALL
$row
EOF_STALL
    counters=$(quick_measure "$dst" "$inode" "$src" "$tx") || { rm -f "$STATE/quick-stall"; return; }
    id="$key/$inode/$src/$dst"
    if [ -r "$STATE/quick-stall" ]; then
        { IFS= read -r saved && IFS= read -r previous && read -r at first hits initial last_rto; } < "$STATE/quick-stall" || :
    fi
    if [ "$saved" != "$id" ] || [ "$previous" != "$counters" ] || [ "$((now-at))" -gt 15 ] || [ "$rto" -lt "${last_rto:-0}" ]; then
        first=$now hits=0 initial=$rto
    fi
    [ "$hits" = 0 ] || [ "$((now-at))" -ge 5 ] || return
    hits=$((hits+1))
    write_state quick-stall "$id" "$counters" "$now $first $hits $initial $rto" || return
    if [ "$hits" -ge 3 ] && [ "$((now-first))" -ge 10 ] && [ "$rto" -gt "$initial" ]; then
        quick_status '上游 RTO 增长且计数停滞。'
        quick_execute stall "$key" "$target" "$target" "$dst $inode $src" "$counters"
    fi
}

quick_tick() {
    local key
    key=$(quick_key) || return
    quick_permitted || return
    quick_followup "$key" || :
    if quick_dns_tick "$key"; then return; fi
    [ ! -e "$STATE/quick-pending" ] || return
    quick_stall_tick "$key"
}
