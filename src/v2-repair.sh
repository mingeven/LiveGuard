# All disruptive actions pass through this worker. The detector only writes proposals.
application_id() {
    local file digest
    have sha256sum || return 1
    for file in "$FS/etc/init.d/passwall" "$FS/usr/share/passwall/app.sh" "$FS/usr/share/passwall/utils.sh"; do
        [ -f "$file" ] && [ ! -L "$file" ] || return 1
        digest=$(sha256sum < "$file") || return 1
        printf '%s\n' "${digest%% *}"
    done | awk 'NR<=3{print} END{if(NR!=3) print "incomplete"}' > "$STATE/app.$$"
    if grep -q incomplete "$STATE/app.$$"; then rm -f "$STATE/app.$$"; return 1; fi
    digest=$(sha256sum < "$STATE/app.$$")
    rm -f "$STATE/app.$$"
    printf '%s\n' "${digest%% *}"
}
# Only a separately operated, device-tested, static fail-closed table may guard
# a full reapply. Refuse dynamic sets and changes to the enrolled protection.
guard_id() {
    local rules digest
    valid_token "$guard_table" && have sha256sum && have nft || return 1
    rules=$(timeout 2 nft -s list table inet "$guard_table" 2>/dev/null) || return 1
    for hook in forward output; do
        printf '%s\n' "$rules" | grep -Eq "hook $hook .*policy drop" || return 1
    done
    if printf '%s\n' "$rules" | grep -Eq 'timeout |dynamic|flags interval|flow add'; then return 1; fi
    digest=$(printf '%s\n' "$rules" | sha256sum) || return 1
    echo "${digest%% *}"
}
protected_path() {
    [ -n "$guard_hash" ] && [ "$(guard_id)" = "$guard_hash" ]
}
# No implicit direct probe. A pinned application and a single local SOCKS
# inbound owned by the core are prerequisites; probes use IPv4 literals only.
proxy_test() {
    local file="$FS$core_config" type addr input destination result
    [ "$mapping" = aligned ] && [ -n "$probe_v4" ] && valid_port "$socks_port" &&
        have curl && protected_path && [ -n "$apply_hash" ] && [ "$(application_id)" = "$apply_hash" ] || return 1
    has_word "$(remote_tcp listen | words)" "127.0.0.1:$socks_port" || return 1
    case "$core" in
        xray) type=protocol; input=port
            [ -z "$(json "$file" '@.routing.rules[*]')" ] || return 1;;
        sing-box) type=type; input=listen_port
            [ -z "$(json "$file" '@.route.rules[*]')$(json "$file" '@.route.final')" ] || return 1;;
        *) return 1;;
    esac
    case "$(json "$file" "@.outbounds[0].$type")" in vless|vmess|shadowsocks|trojan) ;; *) return 1;; esac
    for i in 0 1 2 3; do
        [ "$(json "$file" "@.inbounds[$i].$type")" = socks ] &&
            [ "$(json "$file" "@.inbounds[$i].listen")" = 127.0.0.1 ] &&
            [ "$(json "$file" "@.inbounds[$i].$input")" = "$socks_port" ] && break
    done
    [ "$(json "$file" "@.inbounds[$i].$type")" = socks ] &&
        [ "$(json "$file" "@.inbounds[$i].listen")" = 127.0.0.1 ] &&
        [ "$(json "$file" "@.inbounds[$i].$input")" = "$socks_port" ] || return 1
    [ "$(generation)" = "$revision" ] || return 1
    set -- $probe_v4
    [ "$#" -ge 2 ] && [ "$1" != "$2" ] || return 1
    for destination in "$1" "$2"; do
        map_current "$(generation)" && protected_path || return 1
        quick_peer "$destination" || return 1
        result=$(timeout 3 curl -q -4 --noproxy '' --socks5 "127.0.0.1:$socks_port" --max-time 2 \
            -sI -o /dev/null -w '%{http_code}' "http://$destination/" 2>/dev/null) || continue
        case "$result" in [12345][0-9][0-9]) echo socks-http; return 0;; esac
    done
    echo failed
}
diagnose() {
    read_map && [ ! -e "$PAUSED" ] && [ "$mapping" = aligned ] && map_current "$(generation)" || return 1
    now=$(clock_s)
    read_answers
    local port_test=unknown check
    if quick_peer "$answers" && valid_port "$port"; then
        case "$(probe_port "$answers" "$port")" in 可达*) port_test=open;; 未证实*) port_test=unconfirmed;; esac
    fi
    check=$(proxy_test) || check=unknown
    write_state probe2 "U $revision $(clock_s) $port_test $check"
}
quick_permitted() {
    local at edits
    at=$(clock_s)
    [ "$((at-request_at))" -le 10 ] && [ "$at" -ge "$request_at" ] &&
        [ "$at" -ge "$boot_wait" ] && ! observing "$at" && [ ! -e "$PAUSED" ] &&
        [ ! -e "$LIFECYCLE" ] && [ "$(generation)" = "$expected" ] &&
        [ "$(uci_get 'passwall.@global[0].enabled')" = 1 ] &&
        [ "$(uci_get 'passwall.@global[0].node')" = "$desired" ] || return 1
    edits=$(uci -q changes passwall 2>/dev/null) || return 1
    [ -z "$edits" ] && map_current "$expected"
}
# Reserve before an action. A worker killed at any point cannot spend the same
# budget twice. Repeated unresolved incidents stay latched across daemon restarts.
reserve() {
    local recent
    recent=$(awk -v now="$now" -v gap="$((120+$$%17))" '
        NF==2 && now-$1<600 {n++; print; if(now-$1<gap || now<$1) stop=1}
        END{exit (stop || n>=2)}' "$STATE/actions") || return 1
    write_state actions "${recent:+$recent
}$now $fault"
}
receipt() {
    local elapsed=$(( $(clock_s)-now ))
    write_state receipt "F $now-$$ $now $method $1 $expected $baseline $fault"
    log_event "故障=$fault 动作=$method 结果=$1 原因=$2 耗时=${elapsed}s uptime=$now"
}
cut_socket() {
    local row address result
    [ "$tcp_reconnect" = 1 ] && [ "$mapping" = aligned ] && [ "$core_pid/$core_start" = "$wanted_pid/$wanted_start" ] || return 2
    row=$(quick_old_row "$dst" "$inode" "$src") || return 2
    set -- $row
    case "$fault" in
        direct) [ "$dst" = "$forbid" ] && ! has_word "$answers" "${dst%:*}" || return 2;;
        old) is_ip "$answers" && [ "$answers" = "$reference" ] && [ "$fixed" = - ] &&
            [ "$answers:$port" != "$dst" ] && [ "${dst##*:}" = "$port" ] &&
            [ "$(query_a "$entry" "$switch_dns")" = "$answers" ] || return 2
            case "$(probe_port "$answers" "$port")" in 可达*) ;; *) return 2;; esac;;
        stall) has_word "$answers" "${dst%:*}" && [ "${dst##*:}" = "$port" ] &&
            [ "$4" -gt 0 ] && [ "$5" = 1 ] && [ "$6" -gt 0 ] || return 2;;
        *) return 2;;
    esac
    result=0
    quick_ss "$dst" "$inode" "$src" >/dev/null || result=$?
    [ "$result" != 1 ] || return 2
    if [ "$result" = 0 ] && quick_ss_killable; then
        method=ss
        quick_permitted && quick_old_row "$dst" "$inode" "$src" >/dev/null &&
            quick_ss "$dst" "$inode" "$src" >/dev/null || return 2
        timeout 3 ss -4 -H -n -t -e -K state established src "$src" and dst "$dst" >/dev/null 2>&1 || return 1
        quick_gone "$dst" "$inode" "$src"
    else
        method=nft
        quick_nft_reset "$dst" "$inode" "$src" ""
    fi
}
apply_same_node() {
    [ "$service" = registered ] && protected_path &&
        [ -n "$apply_hash" ] && [ "$(application_id)" = "$apply_hash" ] || return 2
    case "$apply_method" in restart|reload) ;; *) return 2;; esac
    case "$fault:$mapping" in
        udp_rules:aligned) [ -n "$udp_hash" ] && [ "$apply_method" = reload ] && valid_token "$udp_table" && timeout 1 nft -s list table inet "$udp_table" >/dev/null 2>&1 && [ "$(udp_rules)" != "$udp_hash" ] || return 2;;
        core:missing|drift:drift|old_port:aligned) ;;
        collapse:aligned|fallback:aligned)
            [ "$core_pid/$core_start" = "$wanted_pid/$wanted_start" ] &&
                [ "$fixed" = - ] && is_ip "$answers" &&
                remote_tcp detail | awk -v dst="$answers:$port" '$1==dst {ok=1} END{exit !ok}' || return 2;;
        *) return 2;;
    esac
    quick_permitted || return 2
    if [ "$fault" = drift ] || [ "$fault" = old_port ]; then
        quick_peer "$answers" && [ "$fixed" = - ] || return 2
        case "$(probe_port "$answers" "$port")" in 可达*) ;; *) return 2;; esac
    fi
    if [ "$fault" = core ]; then
        have pidof && ! pidof xray sing-box >/dev/null 2>&1 || return 2
    fi
    if [ "$fault" = old_port ]; then
        [ "${dst##*:}" != "$port" ] && quick_old_row "$dst" "$inode" "$src" >/dev/null || return 2
    fi
    quick_permitted && protected_path || return 2
    method="passwall-$apply_method"
    log_event "同节点重应用 影响整个PassWall 授权脚本指纹匹配"
    timeout 18 "$FS/etc/init.d/passwall" "$apply_method" 9>&- >/dev/null 2>&1 &
    local child=$! lost=0
    while kill -0 "$child" 2>/dev/null; do
        protected_path || lost=1
        sleep 1
    done
    wait "$child" && [ "$lost" = 0 ] && protected_path
}
repair() {
    local interval fault plan request_at expected wanted_pid wanted_start baseline dst inode src method result=0
    local now history latest_fault latest_plan checked saved_stamp
    read -r interval fault plan request_at expected wanted_pid wanted_start baseline dst inode src < "$STATE/request" || return 1
    now=$(clock_s)
    method=$plan
    repair_lock || { log_event "恢复拒绝 互斥不可用";return 1; }
    [ "$business_repair" = 1 ] && read_map && quick_permitted || { receipt denied 配置变化或维护;return 1; }
    saved_stamp=$stamp
    history=$(maintenance_audit "$$" /usr/sbin/liveguard) || { receipt denied 无法核查维护;return 1; }
    if audit_blocked "$history"; then receipt denied 并行维护;return 1; fi
    discover "$expected" && read_map && read_answers && quick_permitted ||
        { receipt denied 节点或身份变化;return 1; }
    read -r interval latest_fault latest_plan checked rest < "$STATE/decision"
    if [ "$latest_fault/$latest_plan" != "$fault/$plan" ] || [ "$stamp" != "$saved_stamp" ] ||
        [ "$core_pid/$core_start" != "$wanted_pid/$wanted_start" ] ||
        ! interfaces | grep -q "^I up "; then
        receipt denied 采样或运行代次改变
        return 1
    fi
    if [ "$core_pid" != - ]; then
        local latest
        latest=$(remote_tcp stream) || { receipt denied 连接归属未知;return 1; }
        if printf '%s\n' "$latest" | grep -q '^V '; then receipt denied IPv6出站;return 1; fi
    fi
    if [ "$plan" = apply ] && { ! protected_path || [ -z "$apply_hash" ] || [ "$apply_hash" != "$(application_id)" ]; }; then
        receipt denied 缺少已验防护或应用指纹
        return 1
    fi
    case "$fault" in udp_*)
        [ "$sw/$hw" = 0/0 ] && [ "$dst" = "$udp_target" ] && [ "$src" = "${reconnect_client}:${src##*:}" ] &&
        [ "$latest_plan" = "$plan" ] && cmp -s "$STATE/request" "$STATE/decision" || { receipt denied UDP证据变化;return 1; };;
    esac
    if [ "$plan" = flush ]; then
        local last=0
        [ ! -s "$STATE/dns-budget2" ] || read -r last < "$STATE/dns-budget2"
        [ "$((now-last))" -ge 120 ] && write_state dns-budget2 "$now" || { receipt denied DNS冷却;return 1; }
    else
        touch "$STATE/actions" && reserve || { receipt denied 冷却或十分钟预算;return 1; }
    fi
    receipt started 已预留
    case "$plan" in
        flush)
            resolver=$(nameserver_v4 | head -1)
            processes
            [ "$fixed" = - ] && quick_peer "$reference" && [ "$answers" != "$reference" ] &&
                [ "$reference" = "$(query_a "$entry" "$switch_dns")" ] &&
                quick_permitted && refresh_dns >/dev/null || result=2;;
        udpdel) udp_delete || result=$?;;
        cut) cut_socket || result=$?;;
        apply) apply_same_node || result=$?;;
        *) result=2;;
    esac
    case "$result" in
        0) receipt submitted 等待业务验证;;
        2) receipt denied 目标变化或缺少安全后端;;
        *) receipt failed 未确认执行效果;;
    esac
    return 0
}
