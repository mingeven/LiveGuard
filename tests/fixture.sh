# 带脱敏网络地址的 Linux /proc、PassWall、UCI 和 procd 模拟。
fixture() {
    export LG_FIXTURE="$1"
    FS="$1"
    STATE="$FS/tmp/liveguard-v01"
    CONFIG="$FS/etc/liveguard.conf"
    PAUSED="$FS/etc/liveguard.paused"
    INIT="$FS/etc/init.d/liveguard"
    LIFECYCLE="$FS/tmp/liveguard-v01.lifecycle"
    node_signature= node_checked_at=0 topology_at= profile_checked_at=0
    mkdir -p "$STATE" "$FS/etc/init.d" "$FS/usr/sbin" "$FS/sbin" \
        "$FS/usr/share/passwall" "$FS/tmp/etc/passwall/acl/default" \
        "$FS/proc/222/fd" "$FS/proc/222/net" "$FS/proc/333/fd" "$FS/proc/333/net" \
        "$FS/proc/333/ns" "$FS/proc/self/ns" "$FS/proc/self/net" \
        "$FS/proc/net" "$FS/sys/class/net/br-lan/brif" "$FS/sys/class/net/eth0"
    mkdir -p "$FS/proc/1"
    printf '/sbin/procd\000' > "$FS/proc/1/cmdline"
    chmod 700 "$STATE"
    printf '%s\n' "DISTRIB_DESCRIPTION='OpenWrt fixture'" > "$FS/etc/openwrt_release"
    touch "$FS/etc/rc.common" "$FS/sbin/procd"
    chmod 755 "$FS/sbin/procd"
    cp src/liveguard.conf "$CONFIG"
    cat > "$FS/uci" <<'UCI_EOF'
passwall.@global[0].enabled=1
passwall.@global[0].node=node_new
passwall.@global[0].dns_mode=xray
passwall.@global[0].dns_shunt=dnsmasq
passwall.node_new=nodes
passwall.node_new.address=entry.test
passwall.node_new.port=443
passwall.node_new.remarks=测试入口
passwall.node_new.type=Xray
passwall.node_new.protocol=vless
UCI_EOF
    printf 'nameserver ::1\nnameserver 127.0.0.1\n' > "$FS/etc/resolv.conf"
    printf '8.8.8.8\n1.1.1.1\n' > "$FS/local"
    cp "$FS/local" "$FS/trusted"
    printf '1000.00 0.00\n' > "$FS/proc/uptime"
    printf 'MemAvailable: 30720 kB\n' > "$FS/proc/meminfo"
    printf '1\n' > "$FS/sys/class/net/br-lan/carrier"
    printf '1\n' > "$FS/sys/class/net/eth0/carrier"
    printf 'TMP_PATH=/tmp/etc/${CONFIG}\n' > "$FS/usr/share/passwall/utils.sh"
    cat > "$FS/usr/share/passwall/app.sh" <<'PROFILE_EOF'
NODE=$(config_n_get @global[0] node)
config_file=${GLOBAL_ACL_PATH}/global.json
set_cache_var "ACL_GLOBAL_node" "$NODE"
PROFILE_EOF
    printf "ACL_GLOBAL_node='node_new'\n" > "$FS/tmp/etc/passwall/var"
    for p in 222 333; do
        printf '%s (fixture name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 684 0\n' "$p" > "$FS/proc/$p/stat"
    done
    printf 'dnsmasq\n' > "$FS/proc/333/comm"
    ln -s /usr/sbin/dnsmasq "$FS/proc/333/exe"
    ln -s 'socket:[900]' "$FS/proc/333/fd/5"
    ln -s 'net:[100]' "$FS/proc/333/ns/net"
    ln -s 'net:[100]' "$FS/proc/self/ns/net"
    ln -s ../../333/net/udp "$FS/proc/self/net/udp"
    cat > "$FS/proc/333/net/udp" <<'UDP_EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 900
UDP_EOF
    cat > "$FS/proc/222/net/tcp" <<'TCP_EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1234 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111
   1: 0A02000A:F200 08080808:01BB 01 00000000:00000000 00:00000000 00000000     0        0 222
   2: 0A02000A:F201 0A7100CB:01BB 01 00000000:00000000 00:00000000 00000000     0        0 333
   3: 0100007F:F201 0101007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 444
   4: 0A02000A:1234 08060402:01BB 01 00000000:00000000 00:00000000 00000000     0        0 555
   5: 0A02000A:F205 04030201:01BB 01 00000000:00000000 00:00000000 00000000     0        0 666
TCP_EOF
    for inode in 111 222 333 444 555; do
        ln -s "socket:[$inode]" "$FS/proc/222/fd/$inode"
    done
    set_core xray entry.test 443
    source_profile
    options
    socket_order=little socket_order_checked=1
    prior_good= local_at=0 local_key= host_ips= local_state=unsupported known_local_ips=
}
set_core() {
    local kind="$1" address="$2" port="$3" path=/tmp/etc/passwall/acl/default/global.json
    printf '%s\n' "$kind" > "$FS/proc/222/comm"
    ln -snf "/usr/bin/$kind" "$FS/proc/222/exe"
    printf '/tmp/etc/passwall/bin/%s\000run\000-c\000%s\000' "$kind" "$path" > "$FS/proc/222/cmdline"
    if [ "$kind" = xray ]; then
        printf '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"%s","port":%s,"users":[{"id":"secret-uuid-fixture"}]}]}},{"protocol":"freedom"}],"routing":{"rules":[{"outboundTag":"direct"}]}}\n' "$address" "$port"
    else
        printf '{"outbounds":[{"type":"vless","server":"%s","server_port":%s,"uuid":"secret-uuid-fixture"},{"type":"direct"}],"route":{"rules":[{"outbound":"direct"}]}}\n' "$address" "$port"
    fi > "$FS$path"
}
set_time() { printf '%s.00 0.00\n' "$1" > "$FS/proc/uptime"; }
