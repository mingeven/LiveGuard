# All mutating backends return 2 before any possibly effective action, 1 after an
# uncertain request, and 0 only after the matching old TCP socket has disappeared.
quick_namespace() {
    local ns
    ns=$(readlink "$FS/proc/self/ns/net" 2>/dev/null) || return 1
    [ -n "$ns" ] && [ "$(readlink "$FS/proc/$core_pid/ns/net" 2>/dev/null)" = "$ns" ] &&
        [ "$(stat_start "$core_pid")" = "$core_start" ]
}

quick_old_row() {
    quick_namespace && quick_peer "${1%:*}" && valid_port "${1##*:}" &&
        is_ip "${3%:*}" && valid_port "${3##*:}" || return 1
    remote_tcp detail | awk -v d="$1" -v i="$2" -v s="$3" '
        $1==d && $2==i && $3==s {row=$0;n++} END {if(n==1) print row; else exit 1}'
}

quick_gone() {
    local rows
    [ "$(stat_start "$core_pid")" = "$core_start" ] || return 1
    rows=$(remote_tcp detail) || return 1
    printf '%s\n' "$rows" | awk -v d="$1" -v i="$2" -v s="$3" '
        $1==d && $2==i && $3==s {found=1} END {exit found}'
}

quick_measure() {
    local info result
    info=$(quick_ss "$1" "$2" "$3") && { printf 'ss %s\n' "$info"; return; }
    result=$?
    [ "$result" = 2 ] || return 1
    # Without TCP_INFO, an unchanged positive send queue and increasing unrecovered
    # RTO count are conservative evidence. They are not a byte-ACK counter.
    printf 'proc %s\n' "$4"
}

quick_fresh() {
    local row d i s tx timer rto measure
    row=$(quick_old_row "$1" "$2" "$3") || return 1
    read -r d i s tx timer rto <<EOF_FRESH
$row
EOF_FRESH
    measure=$(quick_measure "$d" "$i" "$s" "$tx") || return 1
    if [ -n "$4" ]; then
        [ "$measure" = "$4" ] && [ "$tx" -gt 0 ] && [ "$timer" = 1 ] && [ "$rto" -gt 0 ] || return 1
    fi
    printf '%s\n' "$measure"
}

quick_ss_killable() {
    have ss || return 1
    if [ -r "$FS/proc/config.gz" ] && have gzip; then
        if gzip -dc "$FS/proc/config.gz" 2>/dev/null | grep -Eq '^# CONFIG_INET_DIAG_DESTROY is not set$|^CONFIG_INET_DIAG_DESTROY=n$'; then return 1; fi
    fi
    timeout 2 ss -h 2>&1 | grep -Eq '(^|[ ,])-K([ ,]|$)|--kill'
}

quick_nft_reset() (
    local dst="$1" inode="$2" src="$3" expect="$4" dir table created=0 i
    [ "$nft_reconnect" = 1 ] && have nft || return 2
    dir=$(mktemp -d "$STATE/.rst.XXXXXXXX") || return 2
    case "$dir" in "$STATE"/.rst.*) ;; *) return 2;; esac
    table="lg_rst_${dir##*.}"
    valid_token "$table" || { rmdir "$dir"; return 2; }
    cleanup() {
        if [ "$created" = 1 ]; then timeout 3 nft delete table ip "$table" >/dev/null 2>&1 || log_event "临时重置表清理受阻 $table，元素会自动过期"; fi
        rm -f "$dir/rules"; rmdir "$dir"
    }
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    # The exclusive create and timed single-port set are the only rule changes.
    # Both IPs, both ports, established state and ACK without SYN/RST are required.
    cat > "$dir/rules" <<EOF_NFT
create table ip $table
add set ip $table active { type inet_service; flags timeout; timeout 6s; }
add element ip $table active { ${src##*:} timeout 6s }
add chain ip $table reset { type filter hook output priority -10; policy accept; }
add rule ip $table reset ip saddr ${src%:*} ip daddr ${dst%:*} tcp sport @active tcp dport ${dst##*:} ct state established tcp flags & (syn | rst | ack) == ack counter reject with tcp reset
EOF_NFT
    timeout 3 nft -c -f "$dir/rules" >/dev/null 2>&1 || return 2
    quick_permitted && quick_fresh "$dst" "$inode" "$src" "$expect" >/dev/null || return 2
    write_state quick-method nft || return 2
    timeout 3 nft -f "$dir/rules" >/dev/null 2>&1 || {
        log_event "nft 重置提交结果不明 $table，限时元素会失效"; return 1; }
    created=1
    i=0
    while [ "$i" -lt 7 ]; do
        quick_gone "$dst" "$inode" "$src" && return 0
        sleep 1; i=$((i+1))
    done
    return 1
)

quick_json() { printf '%s' "$1" | jsonfilter -i /dev/stdin -e "$2" 2>/dev/null; }

# The API is used only for one attributable logical connection on one TCP tunnel.
# Never issue DELETE /connections (all), change routes, expose or enable an API.
quick_clash() (
    local dst="$1" inode="$2" src="$3" expect="$4" f address secret reply id
    [ "$core" = sing-box ] && have curl && quick_peer "$reconnect_client" &&
        valid_token "$run_tag" && quick_namespace || return 2
    [ "$(remote_tcp detail | awk 'NF{n++} END{print n+0}')" = 1 ] || return 2
    f="$FS$core_config"
    address=$(json "$f" '@.experimental.clash_api.external_controller')
    [ "${address%:*}" = 127.0.0.1 ] && valid_port "${address##*:}" &&
        has_word "$(remote_tcp listen | words)" "$address" || return 2
    secret=$(json "$f" '@.experimental.clash_api.secret') || secret=
    case "$secret" in *[!A-Za-z0-9._~+=/-]*) return 2;; esac
    [ "${#secret}" -le 256 ] || return 2
    # curl reads the secret from stdin; no argv, log, config file, or remote API.
    clash_request() {
        printf 'header = "Authorization: Bearer %s"\n' "$secret" |
            curl -q -4 --noproxy '*' -fsS --connect-timeout 1 --max-time 3 -K - "$@"
    }
    reply=$(clash_request "http://$address/connections" 2>/dev/null | head -c 32769)
    [ "${#reply}" -le 32768 ] || return 2
    id=$(quick_json "$reply" '@.connections[0].id') || return 2
    [ -z "$(quick_json "$reply" '@.connections[1]' || :)" ] || return 2
    case "$id" in ''|*[!A-Fa-f0-9-]*) return 2;; esac
    [ "${#id}" = 36 ] && [ "$(quick_json "$reply" '@.connections[0].metadata.sourceIP')" = "$reconnect_client" ] &&
        [ "$(quick_json "$reply" '@.connections[0].metadata.network')" = tcp ] &&
        [ "$(quick_json "$reply" '@.connections[0].chains[*]')" = "$run_tag" ] || return 2
    quick_permitted && quick_fresh "$dst" "$inode" "$src" "$expect" >/dev/null || return 2
    write_state quick-method sing-box-api || return 2
    clash_request -X DELETE "http://$address/connections/$id" >/dev/null 2>&1 || return 1
    sleep 1
    quick_gone "$dst" "$inode" "$src" || return 1
)

# The last backend is an explicitly authorized single dedicated procd instance.
quick_supervised() {
    local reply obj cmd retries count delay
    [ "$(awk '$1=="PPid:" {print $2;exit}' "$FS/proc/$core_pid/status" 2>/dev/null)" = 1 ] || return 1
    reply=$(ubus -t 2 call service list '{"name":"passwall"}' 2>/dev/null) || return 1
    [ "${#reply}" -le 65536 ] || return 1
    obj=$(quick_json "$reply" '@.passwall.instances[*]') || return 1
    # Accept only one registered instance, directly running the observed executable.
    [ "$(printf '%s\n' "$obj" | awk 'END{print NR}')" = 1 ] &&
        [ "$(quick_json "$obj" '@.pid')" = "$core_pid" ] &&
        [ "$(quick_json "$obj" '@.running')" = true ] || return 1
    cmd=$(quick_json "$obj" '@.command[*]') || return 1
    [ "$cmd" = "$(tr '\000' '\n' < "$FS/proc/$core_pid/cmdline")" ] || return 1
    [ "$(readlink "$FS/proc/$core_pid/exe")" = "$core_path" ] || return 1
    delay=$(quick_json "$obj" '@.respawn.timeout')
    retries=$(quick_json "$obj" '@.respawn.retry')
    count=$(quick_json "$obj" '@.respawn_count') || count=
    small_number "$delay" 0 10 && small_number "$retries" 0 9999 || return 1
    [ "$retries" = 0 ] || { small_number "$count" 0 9999 && [ "$count" -lt "$retries" ]; }
}

quick_scope() {
    local digest
    digest=$(snapshot_digest < "$FS$core_config") || return 1
    printf '%s\n' "$core_config/$core/$desired/$entry/$port/$run_node/$switch_dns/$reconnect_client/$digest" | snapshot_digest
}

quick_core_reset() {
    local scope ids file
    [ "$core_reconnect" = 1 ] && quick_peer "$reconnect_client" && quick_supervised &&
        [ "$(remote_tcp detail | awk 'NF{n++} END{print n+0}')" = 1 ] &&
        [ "$(remote_tcp client | awk -F: '{print $1}' | words)" = "$reconnect_client" ] || return 2
    ids=$(owned_inodes "$core_pid") || return 2
    for file in udp udp6 tcp6; do
        [ -r "$FS/proc/$core_pid/net/$file" ] || { [ "$file" != udp ] && continue; return 2; }
        awk -v ids="$ids" 'BEGIN{n=split(ids,a," "); for(i=1;i<=n;i++) own[a[i]]=1} $10 in own {exit 1}' "$FS/proc/$core_pid/net/$file" || return 2
    done
    quick_permitted && quick_fresh "$1" "$2" "$3" "$4" >/dev/null || return 2
    scope=$(quick_scope) || return 2
    quick_supervised && quick_permitted || return 2
    write_state quick-respawn "$scope" "$core_pid $core_start" || return 2
    write_state quick-method procd || return 2
    # No broad service restart; procd alone owns the replacement lifecycle.
    [ "$(stat_start "$core_pid")" = "$core_start" ] && kill -TERM "$core_pid" 2>/dev/null || return 1
    return 1
}
