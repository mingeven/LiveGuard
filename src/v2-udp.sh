# IPv4 conntrack. Two direction tuples and counters only. Never read packets.
udp_rows() {
    local ct="$FS/proc/net/nf_conntrack" size
    size=$(number_file "$FS/proc/sys/net/netfilter/nf_conntrack_count")
    [ -r "$ct" ] && [ "$size" != - ] && [ "$size" -le 1024 ] || return 1
    awk 'NR>1024 {exit 1}
    $1=="ipv4" && $3=="udp" {
        j=0;bid="-";off=0
        for(i=6;i<=NF;i++){
            split($i,x,"=")
            if(x[1]=="src"){j++;s[j]=x[2];b[j]="-"}
            if(x[1]=="dst")d[j]=x[2]
            if(x[1]=="sport")sp[j]=x[2]
            if(x[1]=="dport")dp[j]=x[2]
            if(x[1]=="bytes")b[j]=x[2]
            if(x[1]=="id")bid=x[2]
            if($i~/OFFLOAD/)off=1
        }
        if(j==2 && ++k<=256)print "W",s[1] ":" sp[1],d[1] ":" dp[1],s[2] ":" sp[2],d[2] ":" dp[2],b[1],b[2],off,bid
    } END{if(k>256)exit 1}' "$ct"
}
udp_rules() {
    local rules sum
    valid_token "$udp_table" && have nft && have sha256sum || return 1
    rules=$(timeout 2 nft -s list table inet "$udp_table" 2>/dev/null) || return 1
    [ -n "$rules" ] || return 1
    printf '%s\n' "$rules" | grep -q 'hook prerouting ' &&
        printf '%s\n' "$rules" | grep -Eiq 'udp .*tproxy' || return 1
    sum=$(printf '%s\n' "$rules" | sha256sum) || return 1
    echo "${sum%% *}"
}
udp_sample() {
    local last=0 data rules=- hit=unknown
    [ ! -s "$STATE/udp-at" ] || read -r last < "$STATE/udp-at"
    [ "$((now-last))" -ge 5 ] || return 0
    write_state udp-at "$now" || return
    echo "Q $now ${udp_target:--} ${wanIP:--} ${sw:--} ${hw:--} $udp_cleanup"
    data=$(udp_rows) || return 0
    echo "X ct"
    if [ -n "$udp_target" ] && is_ip "$reconnect_client"; then
        rules=$(udp_rules) || rules=-
        if [ -n "$udp_hash" ] && [ "$rules" != - ]; then
            hit=changed
            [ "$rules" != "$udp_hash" ] || hit=match
        fi
        echo "H2 $hit"
        if valid_token "$udp_chain" && valid_token "$udp_table"; then
            timeout 1 nft -n list chain inet "$udp_table" "$udp_chain" 2>/dev/null |
            awk -v dev="$wan" '/hook forward /{f=1}
            f && NF==19 && $1=="ip" && $2=="saddr" && $4=="ip" && $5=="daddr" && $7=="udp" && $8=="sport" &&
            $10=="udp" && $11=="dport" && $13=="oifname" && $14=="\"" dev "\"" && $15=="counter" && $18=="bytes" &&
            $19~/^[0-9]+$/ {print "O",$3 ":" $9,$6 ":" $12,$19}'
        elif have iptables; then
            timeout 1 iptables -t filter -nvxL FORWARD 2>/dev/null |
            awk -v dev="$wan" '$3=="ACCEPT" && $4=="udp" && $7==dev && $10=="udp" &&
                $11~/^spt:[0-9]+$/ && $12~/^dpt:[0-9]+$/ && NF==12 && $2~/^[0-9]+$/ {
                print "O",$8 ":" substr($11,5),$9 ":" substr($12,5),$2}'
        fi
    fi
    printf '%s\n' "$data"
}
udp_delete() {
    local data
    [ "$udp_cleanup" = 1 ] && [ "$fault" = udp_old ] && [ "$dst" = "$udp_target" ] &&
    [ "${src%:*}" = "$reconnect_client" ] && valid_port "${src##*:}" &&
    [ "$mapping" = aligned ] && [ -n "$udp_hash" ] && have conntrack && protected_path || return 2
    case "$inode" in ''|0|*[!0-9]*) return 2;; esac
    data=$(udp_rows) || return 2
    printf '%s\n' "$data" | awk -v s="$src" -v d="$dst" -v ip="$wanIP" -v id="$inode" '
      $2==s && $3==d {n++;split($5,v,":");if($4==d && v[1]==ip && $8==0 && $9==id)ok=1} END{exit !(n==1 && ok)}' || return 2
    quick_permitted && [ "$(udp_rules)" = "$udp_hash" ] && protected_path || return 2
    timeout 1 conntrack -h 2>&1 | grep -q -- '--id' || return 2
    quick_permitted && [ "$(udp_rules)" = "$udp_hash" ] || return 2
    method=udp-delete
    timeout 2 conntrack -D -f ipv4 -p udp -s "$reconnect_client" -d "${dst%:*}" --sport "${src##*:}" --dport "${dst##*:}" --id "$inode" >/dev/null 2>&1 || return 1
    data=$(udp_rows) || return 1
    printf '%s\n' "$data" | awk -v id="$inode" '$9==id{exit 1}'
}
