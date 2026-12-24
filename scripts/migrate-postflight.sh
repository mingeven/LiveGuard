# 已审阅 V5.x 的三条独立基链。拒绝其他链、提前放行或条件性限制。
lg_migrate_table() {
    LC_ALL=C awk -v name="$1" -v require_ok="$2" '
        $0=="LG_FW4_PRINT_OK" {ok=1; next}
        {
            sub(/^[ \t]+/,""); sub(/[ \t]+$/,""); gsub(/[ \t]+/," ")
            if ($0=="" || substr($0,1,1)=="#") next
            if (!active && $0=="table ip6 " name " {") {active=1; count++}
            if (!active) next
            gsub(/counter packets [0-9]+ bytes [0-9]+/,"counter")
            sub(/ reject with icmpv6 type port-unreachable$/," reject")
            if (depth==1 && $1=="chain") {hook=""; chains++}
            if (depth==2 && $0!="}") {
                if ($1=="type" && $2=="filter" && $3=="hook" && $5=="priority") {hook=$4; hooks++}
                else if (hook=="input" && $0=="iifname != \"lo\" counter drop") incoming++
                else if (hook=="output" && $0=="oifname != \"lo\" counter reject") outgoing++
                else if (hook=="forward" && $0=="counter reject") routed++
                else bad=1
            }
            body=body $0 "\n"
            line=$0
            depth+=gsub(/[{]/,"",line)
            depth-=gsub(/[}]/,"",line)
            if (depth==0) active=0
        }
        END {
            if (bad || count!=1 || active || chains!=3 || hooks!=3 || (require_ok && !ok)) exit 1
            if (incoming!=1 || outgoing!=1 || routed!=1) exit 1
            printf "%s",body
        }'
}
legacy_table() {
    local rules
    rules=$(timeout 4 nft -s list table ip6 liveguard_v5_ipv4only 2>/dev/null) || return 1
    printf '%s\n' "$rules" | lg_migrate_table liveguard_v5_ipv4only 0
}
legacy_protection_matches() {
    local table_now
    [ -n "$BASE_TABLE" ] || return 0
    table_now=$(legacy_table) && [ "$table_now" = "$BASE_TABLE" ]
}
lg_migrate_ipv4_check() {
    local firewall_enabled=0 startup_link boot_table
    if [ -z "$BASE_TABLE" ]; then
        say '警告：无法确认旧版 IPv4 Only 的独立开机来源，重启前须人工核对。'
        return
    fi
    say 'IPv4 Only 当前表已核对 input、output、forward 三个限制。V5 自启会补建该表。'
    if [ -x "$ROOT/etc/init.d/firewall" ]; then
        for startup_link in "$ROOT"/etc/rc.d/S[0-9][0-9]firewall; do
            [ -L "$startup_link" ] || continue
            case "$(readlink "$startup_link" 2>/dev/null)" in
                ../init.d/firewall|/etc/init.d/firewall)
                    firewall_enabled=1
                    break;;
            esac
        done
    fi
    if [ "$firewall_enabled" = 1 ] && command -v fw4 >/dev/null 2>&1; then
        boot_table=$(
            { timeout 5 fw4 print 2>/dev/null && printf '\n%s\n' LG_FW4_PRINT_OK; } |
                lg_migrate_table liveguard_v5_ipv4only 1
        ) || boot_table=
        if [ "$boot_table" = "$BASE_TABLE" ]; then
            printf '%s\n' 'IPv4 Only 开机核查：已启用的防火墙生成了同一张表，找到持久化依据。实际重启后的生效状态待验证。'
            return
        fi
    fi
    printf '%s\n' '警告：仅确认当前 IPv4 Only 表仍存在，无法确认重启后会自动恢复。在确认独立的开机加载来源前，请勿重启软路由。' >&2
}
