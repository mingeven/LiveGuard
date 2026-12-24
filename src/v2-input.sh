# Profile fields are data. Never source a customer configuration or a cache.
settings() {
    lan_networks= wan_networks= switch_dns= reconnect_client= boot_wait=45 tcp_reconnect=0 nft_reconnect=1
    udp_target= udp_table= udp_chain= udp_hash= udp_cleanup=0 active_s=2 idle_s=10 burst_s=1 drop_pct=30 confirm_s=10 stable_s=12
    counter_table= counter_chain= business_repair=0 guard_table= guard_hash= apply_hash= apply_method= forbid= probe_v4= socks_port=
    local key val
    while IFS='=' read -r key val; do
        case "$key" in
            lan_networks|wan_networks) case "$val" in *[!a-zA-Z0-9_.\ -]*) continue;; esac; export "$key=$val";;
            switch_dns|reconnect_client) is_ip "$val" && export "$key=$val";;
            tcp_reconnect|nft_reconnect|udp_cleanup) case "$val" in 0|1) export "$key=$val";; esac;;
            boot_wait) small_number "$val" 10 600 && boot_wait=$val;;
            active_s|burst_s) small_number "$val" 1 3 && export "$key=$val";;
            idle_s) small_number "$val" 5 15 && idle_s=$val;;
            drop_pct) small_number "$val" 10 40 && drop_pct=$val;;
            stable_s|confirm_s) small_number "$val" 10 20 && export "$key=$val";;
            business_repair) [ "$val" = 1 ] && business_repair=1 || business_repair=0;;
            counter_table|counter_chain|udp_table|udp_chain|guard_table) valid_token "$val" && export "$key=$val";;
            apply_method) case "$val" in restart|reload) apply_method=$val;; esac;;
            apply_hash|guard_hash|udp_hash)
                case "$val" in *[!0-9a-f]*) continue;; esac
                [ "${#val}" = 64 ] && export "$key=$val";;
            udp_target|forbid) quick_peer "${val%:*}" && valid_port "${val##*:}" && export "$key=$val";;
            probe_v4) for ip in $val; do
                quick_peer "$ip" && probe_v4="$probe_v4 $ip"
            done;;
            socks_port) valid_port "$val" && socks_port=$val;;
        esac
    done < "$CONFIG"
    socket_order=$(socket_byte_order)
    return 0
}
generation() {
    local file sums
    if have sha256sum; then
        set -- "$CONFIG"
        for file in "$FS/etc/config/passwall" "$FS/etc/config/network" "$FS/etc/config/firewall" "$STATE/event"; do
            [ ! -f "$file" ] || set -- "$@" "$file"
        done
        sums=$(sha256sum "$@" 2>/dev/null) || return 1
        printf '%s
' "$sums" | awk -v n="$#" '
            length($1)==64 && $1~/^[0-9a-f]+$/ {g=g "/" $1; k++}
            END{if(k!=n) exit 1; print g}'
        return
    fi
    for file in "$CONFIG" "$FS/etc/config/passwall" "$FS/etc/config/network" "$FS/etc/config/firewall" "$STATE/event"; do
        if [ -f "$file" ]; then snapshot_digest < "$file" || return 1
        else echo missing; fi
    done | awk 'NR<=5 {g=g "/" $1} END{if(NR!=5) exit 1;print g}'
}
runtime_stamp() {
    stat -c '%i:%Y:%Z:%s' "$FS$1" 2>/dev/null | tr ' ' _
}
# Reparse the actual runtime only on a generation change or slow refresh.
read_map() {
    read -r mapped_at revision core core_pid core_start core_config stamp desired entry port run_host run_port mapping lan wan wan_up proto service wanIP sw hw < "$STATE/map2"
}
discover() {
    local revision="$1" stamp lan wan wan_up proto service
    lan_networks=${lan_networks:-$(zone_networks lan)}
    wan_networks=${wan_networks:-$(zone_networks wan)}
    lan_networks=${lan_networks:-lan}
    wan_networks=${wan_networks:-wan}
    source_profile
    load_node
    processes
    runtime_config
    network_topology
    set -- $lan_devices
    lan=-
    [ "$#" = 1 ] && lan=$1
    set -- $wan_summary
    wan=- wan_up=? proto=?
    if [ "$#" = 1 ]; then
        wanIP=${1#*:}
        wan=${1#*/}; wan=${wan%%:*}
        case "$topology" in *"/$wan/true/"*|*"/$wan/1/"*) [ "${1#*:}" = 无IPv4 ] || wan_up=up;; *"/$wan/false/"*|*"/$wan/0/"*) wan_up=down;; esac
        proto=$(uci_get "network.${1%%/*}.proto")
        valid_token "$proto" || proto=unknown
    fi
    sw=$(uci_get 'firewall.@defaults[0].flow_offloading')
    hw=$(uci_get 'firewall.@defaults[0].flow_offloading_hw')
    case "$sw/$hw" in [01]/[01]) ;; *) sw=- hw=-;; esac
    service=unknown
    if have ubus; then
        local reply
        if reply=$(ubus -t 1 call service list '{"name":"passwall"}' 2>/dev/null); then
            service=absent
            printf '%s' "$reply" | grep -q '"passwall"' && service=registered
        fi
    fi
    stamp=-
    [ -z "$core_config" ] || stamp=$(runtime_stamp "$core_config")
    [ -n "$stamp" ] || stamp=-
    mapping=limited
    if [ "$enabled" = 0 ]; then mapping=off
    elif [ "$profile" = global ] && [ "$enabled" = 1 ] && [ -n "$desired" ] &&
         [ -n "$entry" ] && [ -n "$port" ] && [ -z "$complex$runtime_complex" ]; then
        if [ -z "$core_pid$passwall_pids" ] && ! pidof xray sing-box >/dev/null 2>&1 && have pidof; then
            mapping=missing
        elif [ "$main_runtime/$run_tcp" = 1/1 ] && [ -n "$run_host$run_port" ] && [ -n "$run_node" ]; then
            mapping=aligned
            if [ "$run_node" != "$desired" ] || [ "$port" != "$run_port" ]; then mapping=drift
            elif [ "$entry" != "$run_host" ]; then
                if is_ip "$run_host"; then mapping=pinned; else mapping=drift; fi
            fi
        fi
    fi
    [ "$revision" = "$(generation)" ] || return 1
    write_state map2 "$(clock_s) $revision ${core:--} ${core_pid:--} ${core_start:--} ${core_config:--} ${stamp:--} ${desired:--} ${entry:--} ${port:--} ${run_host:--} ${run_port:--} $mapping $lan $wan $wan_up $proto $service ${wanIP:--} $sw $hw"
}
map_current() {
    [ "$revision" = "$1" ] || return 1
    [ "$core_pid" != - ] || return 0
    [ "$(stat_start "$core_pid")" = "$core_start" ] && {
        if [ "$stamp" = - ]; then [ "$business_repair" = 0 ]; else [ "$(runtime_stamp "$core_config")" = "$stamp" ]; fi
    }
}
resolve_job() {
    read_map || return
    local resolver address other hosts
    resolver=$(nameserver_v4 | head -1)
    if is_ip "$entry"; then address=$entry
    else
        if quick_peer "$switch_dns" && [ "$switch_dns" != "$resolver" ]; then
            query_a "$entry" "$switch_dns" > "$STATE/other.tmp" &
            local child=$!
            address=$(query_a "$entry" "$resolver")
            wait "$child"
            other=$(cat "$STATE/other.tmp")
        else address=$(query_a "$entry" "$resolver"); fi
    fi
    hosts=$(static_hosts)
    write_state dns2 "$(clock_s) $revision $entry $port ${address:--}" "${other:--}" "${hosts:--}"
}
read_answers() {
    local sequence key host p
    answers=- reference=- fixed=- dns_time=0
    [ -s "$STATE/dns2" ] || return 0
    { read -r sequence key host p answers; read -r reference; read -r fixed; } < "$STATE/dns2"
    if [ "$key/$host/$p" = "$revision/$entry/$port" ] && [ "$((now-sequence))" -le 25 ]; then
        dns_time=$sequence
    else answers=- reference=- fixed=-; fi
}
number_file() {
    local value
    if read -r value 2>/dev/null < "$1"; then
        case "$value" in ''|*[!0-9]*) ;; *) echo "$value"; return;; esac
    fi
    echo -
}
interfaces() {
    local base="$FS/sys/class/net" route carrier lease=unknown mem ct cap cpu idle
    route=unknown
    if [ "$wan" != - ] && [ -r "$FS/proc/net/route" ]; then
        route=$(awk -v dev="$wan" 'NR>1 && $1==dev && $2=="00000000" && $4~/[13579BbDdFf]$/ {seen=1}
            END{print seen?"up":"unknown"}' "$FS/proc/net/route")
    fi
    carrier=$(number_file "$base/$wan/carrier")
    if [ "$wan_up" = down ] || [ "$carrier" = 0 ]; then route=down; fi
    [ "$wan_up" = up ] || [ "$route" != up ] || route=unknown
    if [ -r "$FS/tmp/dhcp.leases" ]; then
        lease=$(awk -v ip="$reconnect_client" '$3==ip{hit=1} END{print hit?"listed":"unconfirmed"}' "$FS/tmp/dhcp.leases")
    fi
    mem=$(awk '/^MemAvailable:/{print $2;exit}' "$FS/proc/meminfo" 2>/dev/null)
    ct=$(number_file "$FS/proc/sys/net/netfilter/nf_conntrack_count")
    cap=$(number_file "$FS/proc/sys/net/netfilter/nf_conntrack_max")
    printf 'I %s %s %s %s %s %s %s %s %s %s\n' "$route" "$lease" "${mem:--}" "$ct" "$cap" \
        "$(number_file "$base/$lan/statistics/rx_bytes")" "$(number_file "$base/$wan/statistics/tx_bytes")" \
        "$(number_file "$base/$wan/statistics/rx_bytes")" "$(number_file "$base/$lan/ifindex")" "$(number_file "$base/$wan/ifindex")"
    awk 'NR==1 && $1=="cpu"{for(i=2;i<=9;i++) sum+=$i; printf "C %.0f %.0f\n",sum,$5+$6}' "$FS/proc/stat" 2>/dev/null
}
# Socket census encodes only endpoints, inode and TCP_INFO. No process arguments.
statistics() {
    local last=0 file count
    if have ss && timeout 1 ss -HntieO state established 2>/dev/null |
        awk 'NR>1500 {exit}
        {ino=ack=rx=rtt=ret="-"; a=b=""
         for(i=1;i<=NF;i++){
             if($i~/^ino:[0-9]+$/) ino=substr($i,5)
             if($i~/^bytes_acked:[0-9]+$/) ack=substr($i,13)
             if($i~/^bytes_received:[0-9]+$/) rx=substr($i,16)
             if($i~/^rtt:[0-9]/){split(substr($i,5),v,"/"); rtt=v[1]+0}
             if($i~/^retrans:[0-9]+\/[0-9]+$/){split($i,v,"/");ret=v[2]}
             if($i~/^[0-9.]+:[0-9]+$/ || substr($i,2,7)=="::ffff:"){
                if(substr($i,2,7)=="::ffff:") $i=substr($i,9); sub(/\135/,"",$i); if(a=="") a=$i; else b=$i
             }
         }
         if(ino!="-" && b!="" && (ack!="-" || rx!="-")){print "S",ino,a,b,ack,rx,rtt,ret; got=1}}
         END{exit !got}'; then
        [ -n "$counter_table" ] || return
    fi
    # Optional read-only existing ip/output rule. Accept only a single,
    # unqualified exact IP/port rule. Never create accounting rules.
    if valid_token "$counter_table" && valid_token "$counter_chain" && have nft &&
        is_ip "$answers" && valid_port "$port"; then
        local rules
        if rules=$(timeout 1 nft -n list chain ip "$counter_table" "$counter_chain" 2>/dev/null) &&
            printf '%s\n' "$rules" | awk -v ip="$answers" -v port="$port" '
                /hook output / {out=1}
                NF==11 && $1=="ip" && $2=="daddr" && $3==ip && $4=="tcp" && $5=="dport" &&
                  $6==port && $7=="counter" && $8=="packets" && $10=="bytes" && $11~/^[0-9]+$/ {matched++;value=$11}
                END {if(out && matched==1) print "N",ip ":" port,value;else exit 1}'; then return; fi
    fi
    # Capped and slow only. First (original) direction includes retransmissions.
    file="$FS/proc/net/nf_conntrack"
    [ -r "$file" ] || return 0
    [ ! -s "$STATE/ct-last" ] || read -r last < "$STATE/ct-last"
    [ "$((now-last))" -ge 10 ] || return 0
    count=$(number_file "$FS/proc/sys/net/netfilter/nf_conntrack_count")
    [ "$count" != - ] && [ "$count" -le 2048 ] || return 0
    echo "$now" > "$STATE/ct-last"
    awk 'NR>2048 {exit}
        $1=="ipv4" && $3=="tcp" && $6=="ESTABLISHED" && $7~/^src=/ && $11~/^packets=/ && $12~/^bytes=[0-9]+$/ {
            print "K",substr($7,5) ":" substr($9,7),substr($8,5) ":" substr($10,7),substr($12,7)
        }' "$file"
}
collect() {
    local epoch rows status=unknown protected=0
    epoch=$(generation) || return 1
    now=$(clock_s)
    if ! read_map 2>/dev/null || ! map_current "$epoch" || [ "$((now-mapped_at))" -ge 15 ] ||
        { [ "$core_pid" = - ] && [ "$mapping" != off ]; }; then
        discover "$epoch" && read_map || return 1
    fi
    read_answers
    if [ "$core_pid" != - ] && rows=$(remote_tcp stream); then status=read; fi
    if [ -e "$PAUSED" ] || [ -d "$LIFECYCLE" ] || observing "$now" || [ "$now" -lt "$boot_wait" ]; then protected=1; fi
    read -r now rest < "$FS/proc/uptime" || return 1
    now=${now%%.*}
    printf 'M %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s\n' "$now" "$revision" "$desired" "$entry" "$port" "$core" "$core_pid" "$core_start" "$mapping" "$status" "$protected" \
        "${reconnect_client:--}" "${forbid:--}" "$business_repair" "$tcp_reconnect" "$service" "$proto" "${socket_order:--}"
    printf 'A %s %s\nR %s\nH %s\n' "$dns_time" "$answers" "$reference" "$fixed"
    printf '%s\n' "$rows"
    echo "J $active_s $idle_s $burst_s $drop_pct $confirm_s $stable_s"
    udp_sample
    interfaces
    [ "$status" != read ] || statistics
    if [ -r "$FS/proc/$core_pid/net/tcp6" ]; then echo "Z tcp6"; fi
    if [ -r "$FS/proc/$core_pid/net/udp6" ]; then echo "Z udp6"; fi
    return 0
}
