# 一次性体检。这里的诊断不创建文件，也不执行用户脚本。
file_bytes() { [ -f "$1" ] && wc -c < "$1" || printf '0\n'; }
installed_version() {
    [ ! -L "$BIN" ] || return 1
    sed -n "s/^VERSION='\([0-9][0-9.]*\)'$/\1/p" "$BIN" 2>/dev/null | head -n 1
}
space_plan() {
    local path unit value
    overlay="$ROOT/overlay"
    [ -d "$overlay" ] || overlay="$ROOT/etc"
    persist_free=$(free_kib "$overlay")
    bin_free=$(free_kib "$ROOT/usr/sbin")
    tmp_free=$(free_kib "$ROOT/tmp")
    storage_unit=4096
    tmp_unit=4096
    for path in "$ROOT/etc" "$ROOT/usr/sbin" "$overlay" "$ROOT/tmp"; do
        unit=$(stat -f -c '%S' "$path" 2>/dev/null) || unit=
        case "$unit" in ''|*[!0-9]*) continue;; esac
        [ "${#unit}" -le 8 ] && [ "$unit" -gt 0 ] || continue
        if [ "$path" = "$ROOT/tmp" ]; then
            [ "$unit" -le "$tmp_unit" ] || tmp_unit=$unit
        elif [ "$unit" -gt "$storage_unit" ]; then
            storage_unit=$unit
        fi
    done
    storage_estimate=0 tmp_estimate=0
    if [ "$OLD" = 1 ]; then
        backup_core=$(file_bytes "$BIN")
        backup_init=$(file_bytes "$SERVICE")
        backup_bytes=$((backup_core + backup_init))
    elif [ -n "$LEGACY" ]; then
        backup_core=$(file_bytes "$LEGACY_BIN")
        backup_init=$(( $(file_bytes "$SERVICE") + $(file_bytes "$CONF") ))
        backup_bytes=$((backup_core + backup_init))
    else
        backup_core=0 backup_init=0 backup_bytes=0
    fi
    for value in $PAYLOAD_SIZES; do
        storage_estimate=$((storage_estimate + (value + storage_unit - 1) / storage_unit * storage_unit))
        tmp_estimate=$((tmp_estimate + (value + tmp_unit - 1) / tmp_unit * tmp_unit))
    done
    for value in "$backup_core" "$backup_init"; do
        tmp_estimate=$((tmp_estimate + (value + tmp_unit - 1) / tmp_unit * tmp_unit))
    done
    # 另预留两份 256 KiB，覆盖粘贴包装、嵌入脚本和失败恢复文件的临时开销。
    tmp_need=$(((tmp_estimate + 12 * tmp_unit + 1023) / 1024 + 512))
    persist_need=$(((storage_estimate + (backup_bytes + storage_unit - 1) / storage_unit * storage_unit + 8 * storage_unit + 1023) / 1024))
    if [ "$OLD" = 1 ];then persist_need=$((persist_need + 32 + $(file_bytes "$CONF") / 1024));fi
    [ "$persist_need" -ge 256 ] || persist_need=256
}
space_ok() {
    [ -n "$persist_free" ] && [ -n "$bin_free" ] && [ -n "$tmp_free" ] ||
        die '无法确认持久存储或 /tmp 可用空间。'
    [ "$persist_free" -ge "$persist_need" ] && [ "$bin_free" -ge "$persist_need" ] ||
        die "持久存储剩余 $persist_free KiB（核心目录 $bin_free KiB），至少需要 $persist_need KiB。"
    [ "$tmp_free" -ge "$tmp_need" ] ||
        die "/tmp 剩余 $tmp_free KiB，需要 $tmp_need KiB（含备份和暂存）。"
}
filesystem_identity() {
    local path digest
    for path in /etc/config/passwall /etc/config/firewall /etc/config/network /etc/config/dhcp /etc/hosts; do
        if [ -f "$FS$path" ]; then
            digest=$(snapshot_digest < "$FS$path") || return 1
            printf '%s %s\n' "$path" "$digest"
        else
            printf '%s missing\n' "$path"
        fi
    done
}
verify_instance() {
    local reply pid ticks
    read -r pid ticks < "$STATE/daemon" || return 1
    [ "$(stat_start "$pid")" = "$ticks" ] || return 1
    reply=$(ubus -t 2 call service list '{"name":"liveguard"}' 2>/dev/null) || return 1
    [ "$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].pid')" = "$pid" ] &&
        [ "$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].running')" = true ] &&
        [ "$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].command[0]')" = /usr/sbin/liveguard ] &&
        [ "$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].command[1]')" = daemon ]
}
verify_runtime() {
    local pid ticks line rss watch parent sample_at now i identity
    ready && verify_instance || die 'procd 新实例、命令、运行状态与守护 PID 不一致。'
    read -r pid ticks < "$STATE/daemon" || die '缺少守护身份。'
    read -r line < "$STATE/schedule" || die '缺少实际调度参数。'
    [ "$line" = "$pid $ticks $RELEASE 2 10 5 15 32 0" ] ||
        die '守护实际周期、日志授权或版本与配置不一致。'
    rss=$(awk '$1=="VmRSS:" && $3=="kB" {print $2; exit}' "$ROOT/proc/$pid/status")
    case "$rss" in ''|*[!0-9]*) die "无法验证守护 PID $pid RSS。";; esac
    [ "$rss" -gt 0 ] && [ "$rss" -le 4882 ] || die "守护 RSS $rss KiB 不符合 5 MB 目标。"
    for i in 1 2 3 4 5 6 7 8 9; do
        if [ -s "$STATE/cycle" ] && read -r parent identity watch < "$STATE/cycle" &&
           [ "$parent/$identity" = "$pid/$ticks" ]; then break; fi
        sleep 1
    done
    case "$watch" in ''|*[!0-9]*) die '缺少有效监督进程。';; esac
    [ "$parent/$identity" = "$pid/$ticks" ] && read -r sample_at < "$STATE/last-sample" &&
        now=$(clock_s) && [ "$((now-sample_at))" -ge 0 ] && [ "$((now-sample_at))" -le 20 ] ||
        die '当前实例未完成有效检测循环。'
    rss=$(awk -v owner="$pid" -v rss="$rss" '$1=="PPid:" && $2==owner{ok=1}
        $1=="VmRSS:" && $3=="kB" && $2>0 {extra=$2} END{if(!ok || !extra)exit 1;print rss+extra}' "$ROOT/proc/$watch/status") ||
        die '监督进程身份或内存未核实。'
    [ "$rss" -le 4882 ] || die "守护与监督合计 RSS $rss KiB 超过 5 MB。"
    say "procd PID $pid 启动 $ticks，监督 PID $watch，常驻合计 RSS $rss KiB，检测循环已完成。"
}
# 仅比较已观察到的运行入口与同端口候选，短连接消失不能证明绕行。
network_evidence() {
    local pid ticks paths= config digest ids proto file ipv6=0 seen=0 hits candidate
    local strategy= field v
    runtime_config
    if [ -n "$core_config" ]; then
        for field in '@.outbounds[*].streamSettings.sockopt.domainStrategy' '@.outbounds[*].domain_strategy' '@.outbounds[*].settings.domainStrategy'; do
            v=$(json "$ROOT$core_config" "$field" | awk '/^(UseIPv4|ForceIPv4|ipv4_only|prefer_ipv4|UseIPv6|ForceIPv6|ipv6_only|prefer_ipv6)$/ {print}' | words)
            [ -z "$v" ] || strategy="$strategy $v"
        done
    fi
    say "代理配置解析策略线索 ${strategy:-未声明或未识别}，单项策略不能证明全局 IPv4 Only。"
    socket_order=$(socket_byte_order)
    candidate=$(remote_tcp | awk -v port="$run_port" 'NF && split($1,p,":")==2 && p[2]==port && !v[$1]++ && ++n<=4 {print $1}' | words)
    for pid in $passwall_pids; do
        ticks=$(stat_start "$pid") || return 1
        config=$(proc_config "$pid") || return 1
        [ -n "$config" ] && [ -f "$ROOT$config" ] || return 1
        digest=$(snapshot_digest < "$ROOT$config") || return 1
        paths="$paths $pid/$ticks/$config/$digest"
        ids=$(owned_inodes "$pid") || ids=
        [ -n "$ids" ] || continue
        for proto in tcp6 udp6; do
            file="$ROOT/proc/$pid/net/$proto"
            [ -r "$file" ] || continue
            hits=$(awk -v ids="$ids" '
                BEGIN {n=split(ids,a," "); for(i=1;i<=n;i++) own[a[i]]=1}
                $10 in own && $4=="01" {
                    split($3,r,":"); addr=toupper(r[1])
                    if (addr ~ /^0+$/ || addr ~ /^0+1$/ || addr=="00000000000000000000000001000000") next
                    if (substr(addr,1,24) ~ /^0000000000000000(FFFF0000|0000FFFF)$/) next
                    k++
                } END {print k+0}' "$file") || continue
            seen=$((seen+1)) ipv6=$((ipv6+hits))
        done
        [ "$(stat_start "$pid")" = "$ticks" ] || return 1
    done
    network_identity="$network_identity|$paths|$run_host|$run_port|$enabled"
    endpoint="${run_host:-未确认}:${run_port:-?}｜同端口 IPv4 TCP ${candidate:-未见或无法归属}"
    say "运行入口 $endpoint｜代理 PID/启动 ${core_pid:-?}/${core_start:-?}"
    say "代理 IPv6 已连接套接字线索 $ipv6（可读协议表 $seen），静态约束与全部出站路径仍需核对。"
    [ "$ipv6" -eq 0 ] || die '发现非回环 IPv6 连接线索，无法确认 IPv4 Only，保留现场。'
}
network_baseline() {
    source_profile
    load_node
    processes
    local files config_sig mounts mount_sig
    files=$(filesystem_identity) || return 1
    config_sig=$(
        { uci -q show passwall 2>/dev/null || printf '\n%s\n' 'passwall UCI unavailable'; } | snapshot_digest
    ) || return 1
    mounts=$(audit_mounts) || return 1
    mount_sig=$(printf '%s\n' "$mounts" | snapshot_digest) || return 1
    network_identity="$files|$config_sig|${core:-?}|${core_pid:-?}|${core_start:-?}|$mount_sig"
    network_evidence || return 1
    if [ -n "$core_start" ] && [ -n "$core" ]; then
        passwall_running="已观察到运行代理 PID $core_pid"
    elif [ -n "$cores" ]; then
        passwall_running=存在内核进程，主实例无法确认
    elif [ "${enabled:-}" = 0 ]; then
        passwall_running=配置停用
    else
        passwall_running=未确认运行
    fi
}
preflight() {
    local firmware available passwall_install hosts mounts
    space_plan
    if [ "${LG_TIMER:-}" = internal ];then
        say '未找到系统 timeout，验证内置超时保护。'
        have sleep && FS= stat_start "$$" >/dev/null || die '内置超时保护需要 sleep 和可读进程身份。'
        local timer_rc=0
        timeout -s KILL 1 sleep 3 >/dev/null 2>&1 || timer_rc=$?
        [ "$timer_rc" = 137 ] || die "内置超时保护自检失败，退出码 $timer_rc。"
    fi
    timeout -s KILL 2 /bin/sh -c 'exit 0' >/dev/null 2>&1 || die '超时保护常规执行失败。' 
    say "超时保护自检通过 $LG_TIMER"
    for tool in ss nft curl flock jsonfilter ubus; do
        have "$tool" || say "能力受限 $tool 缺失"
    done
    [ ! -r "$ROOT/proc/net/nf_conntrack" ] || say '检测到连接跟踪表，字节计数待核实。'
    firmware=$(awk -F"'" '/^(DISTRIB_DESCRIPTION|DISTRIB_RELEASE)=/ {printf "%s ", $2}' "$ROOT/etc/openwrt_release" 2>/dev/null | clean)
    available=$(awk '/^MemAvailable:/ {print $2; exit}' "$ROOT/proc/meminfo" 2>/dev/null)
    network_baseline && firewall_audit ||
        die '无法生成可靠的网络基线指纹，需要设备已有的 sha256sum 或 cksum。'
    BASE_ENDPOINT=$endpoint
    BASE_NETWORK=$network_identity
    BASE_TABLE=
    if [ "$mode" = legacy ]; then
        case "$LEGACY" in
            5.*) BASE_TABLE=$(legacy_table) || die '未核实 V5 IPv4 Only 三条限制，禁止迁移。';;
        esac
        lg_migrate_ipv4_check
    elif BASE_TABLE=$(legacy_table); then
        lg_migrate_ipv4_check
    else
        BASE_TABLE=
    fi
    BASE_FIREWALL=$firewall_evidence
    hosts=$(audit_host_count)
    mounts=$(audit_mounts | awk 'NF>0 {print $2; if (++n>=10) exit}' | words)
    passwall_install=未发现安装文件
    if [ -f "$ROOT/etc/init.d/passwall" ] || [ -f "$ROOT/usr/share/passwall/app.sh" ]; then
        passwall_install=发现安装文件
    fi
    say "===== LiveGuard V$RELEASE ====="
    say "系统环境 ${firmware:-未知}｜CPU $(uname -m)"
    say "剩余空间 持久 ${persist_free:-未知} KiB（${overlay#"$ROOT"}）｜核心目录 ${bin_free:-未知} KiB｜/tmp ${tmp_free:-未知} KiB｜可用内存 ${available:-未知} KiB"
    say "安装空间计划 发布逻辑 $PAYLOAD_BYTES 字节｜块分配预估 $storage_estimate 字节｜安装至少需持久 $persist_need KiB、/tmp $tmp_need KiB｜旧核心和服务备份 $backup_bytes 字节"
    say "PassWall $passwall_install｜$passwall_running｜内核 ${cores:-未确认}"
    say "静态 hosts 外部样式固定条目 ${hosts:-无法读取}｜当前配置入口 ${entry:-未知}"
    say "内核挂载 ${mounts:-未见匹配}; 具体挂载状态按本机 mountinfo 取证"
    say "防火墙 $firewall_summary"
    say "现有 LiveGuard ${OLD_VERSION:-未识别已安装版本}"
    if [ -f "$CONF" ] && awk -F= '$1=="passwall_log_manage" && $2~/^[01]$/ && NF==2 {on=$2} END {exit on!=1}' "$CONF"; then
        say '旧版日志授权保留在配置，2.0 仅读取。'
    else
        say '2.0 不清理 PassWall 日志。'
    fi
    if [ -n "$LEGACY" ]; then
        say "已匹配历史 V$LEGACY 的程序和 procd 脚本。迁移须另行授权，详见兼容说明。"
    fi
    HISTORY=$(maintenance_audit "$$" "$installer_path")
    audit_print "$HISTORY"
    if audit_blocked "$HISTORY"; then say '冲突状态 存在活动维护风险'; else say '冲突状态 未发现活动阻断项'; fi
}
postflight() {
    local count logical rows allocated backup_size version
    CONFIG=$CONF
    options
    version=$("$BIN" version) && [ "$version" = "LiveGuard V$RELEASE 测试版" ] || die '已安装版本核对失败。'
    say "$version"
    if [ "$OLD" = 0 ]; then cmp -s "$CONF" "$STAGE/liveguard.conf" || die '默认配置写入不完整。'
    else [ "$(snapshot_digest < "$CONF")" = "$OLD_CONF_DIGEST" ] || die '原有设置在升级期间发生变化。'; fi
    cmp -s "$BIN" "$STAGE/liveguard" && cmp -s "$SERVICE" "$STAGE/liveguard.init" &&
        [ -s "$CONF" ] && [ ! -L "$CONF" ] && grep -Fqx '# LiveGuard owned configuration' "$CONF" &&
        [ -x "$BIN" ] && [ -x "$SERVICE" ] || die '安装验收失败，核心、服务或配置完整性不符。'
    ready && service enabled >/dev/null 2>&1 || die '安装验收失败，守护进程或开机自启未就绪。'
    count=$("$BIN" internal-process-count) || die '无法核对守护进程数量。'
    [ "$count" = 1 ] || die "安装验收失败，实际守护进程数 $count。"
    verify_runtime
    rows=$(legacy_processes) || die '无法完成 /proc 退场复核。'
    [ -z "$rows" ] || die "旧版进程未退出（PID PPID 类型 启动 状态 exe）：$rows"
    if [ "$mode" = legacy ]; then
        legacy_descendants_gone || die "$LEGACY_STATE_ERROR"
    fi
    if [ "$mode" = legacy ] || [ -n "$BASE_TABLE" ]; then
        legacy_protection_matches || die '迁移后 IPv4 Only 三条规则变化或不可读。'
        lg_migrate_ipv4_check
    fi
    network_baseline && firewall_audit ||
        die '安装验收无法生成可靠的网络基线指纹，仅回滚本次动作。'
    [ "$endpoint" = "$BASE_ENDPOINT" ] || say "连接取样发生变化，需核对短连接。原 $BASE_ENDPOINT，现 $endpoint"
    [ "$network_identity" = "$BASE_NETWORK" ] && [ "$firewall_evidence" = "$BASE_FIREWALL" ] ||
        die '安装验收发现 PassWall、内核或网络配置快照变化，仅撤销本次 LiveGuard 安装动作。'
    HISTORY=$(maintenance_audit "$$" "$installer_path")
    if audit_blocked "$HISTORY"; then audit_print "$HISTORY"; die '安装验收发现活动维护冲突。'; fi
    logical=$(( $(file_bytes "$BIN") + $(file_bytes "$SERVICE") + $(file_bytes "$CONF") + $(file_bytes "$PAUSED") ))
    [ "$logical" -le 100000 ] || die "安装验收失败，持久文件 $logical 字节超过目标。"
    persist_free=$(free_kib "$overlay")
    bin_free=$(free_kib "$ROOT/usr/sbin")
    [ -n "$persist_free" ] && [ -n "$bin_free" ] && [ "$persist_free" -gt 0 ] && [ "$bin_free" -gt 0 ] ||
        die '安装验收无法确认剩余持久存储。'
    if have du; then
        allocated=$(du -k "$BIN" "$SERVICE" "$CONF" 2>/dev/null | awk 'NF {n++; a+=$1} END {if(n==3) print a}')
        say "三个安装文件本机分配 ${allocated:-未知} KiB"
        if [ -n "$LEGACY_BACKUP" ]; then
            backup_size=$(du -sk "$LEGACY_BACKUP" | awk '{print $1}')
            say "本次历史备份 ${backup_size:-未知} KiB（另计）"
        fi
    fi
    say "安装体积 $logical 字节｜持久剩余 $persist_free KiB｜核心目录剩余 $bin_free KiB"
    say "后台服务 已就绪（$count 个）｜开机自启 已运行并启用｜PassWall $passwall_running"
    say "网络基线 可读取的快照一致｜防火墙 $firewall_summary"
    case "$firewall_summary" in 未确认*) say '警告：未能读取现有防火墙，IPv4 Only 保护仍待核实。';; esac
    if [ "$MUTATED" = 1 ]; then
        local now stamp
        now=$(clock_s) || die '无法读取启动时钟。'
        case "$now" in ''|*[!0-9]*) die '无效的启动时钟。';; esac
        stamp=$(mktemp "$STATE/.observe.XXXXXX") && printf '%s\n' "$((now+300))" > "$stamp" &&
            mv -f "$stamp" "$STATE/observe-until" || die '无法设置五分钟观察期。'
        say '观察期 300 秒，禁止自动网络恢复。'
    fi
    "$BIN" status || die '安装验收无法读取 LiveGuard 当前状态。'
    ready && verify_instance || die '最终复核时守护与 procd 状态变化。' 
}
