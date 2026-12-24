tmp_usage() {
    df -Pk "$FS/tmp" 2>/dev/null | awk 'NR>1 && $4~/^[0-9]+$/ && $5~/^[0-9]+%$/ {
        sub(/%$/,"",$5); value=$4 " " $5
    } END {if(value!="") print value}'
}

# 只识别规范路径上的 root 普通单链接文件，且与 /tmp 在同一文件系统。
log_metadata() {
    local path="$1" data
    [ -f "$path" ] && [ ! -L "$path" ] &&
        [ "$(readlink -f "$path" 2>/dev/null)" = "$path" ] || return 1
    data=$(stat -c '%d:%i:%u:%h:%a:%s:%b' "$path" 2>/dev/null) || return 1
    case "$data" in ''|*[!0-9:]*) return 1;; esac
    IFS=: read -r log_dev log_inode log_uid log_links log_mode log_bytes log_blocks <<EOF_META
$data
EOF_META
    [ "$log_dev" = "$tmp_dev" ] && [ "$log_uid" = 0 ] && [ "$log_links" = 1 ] || return 1
    case "$log_mode" in [0-7][0145][0145]|0[0-7][0145][0145]) ;; *) return 1;; esac
    case "$log_inode:$log_bytes:$log_blocks" in :*|*::*|*:) return 1;; esac
    [ "${#log_bytes}" -le 12 ] && [ "${#log_blocks}" -le 12 ]
}

log_append_writers() {
    local path="$1" dir p fd target flags value config bin found=0
    [ -r "$FS/proc/1/cmdline" ] || return 1
    for dir in "$FS"/proc/[0-9]*/fd; do
        [ -d "$dir" ] || continue
        [ -r "$dir" ] && [ -x "$dir" ] || return 1
        p=${dir%/fd}; p=${p##*/}
        for fd in "$dir"/[0-9]*; do
            [ -L "$fd" ] || continue
            target=$(readlink "$fd" 2>/dev/null) || { [ ! -L "$fd" ] && continue; return 1; }
            [ "$target" = "$path" ] || continue
            flags=$(awk '$1=="flags:" {print $2; exit}' "${dir%/fd}/fdinfo/${fd##*/}" 2>/dev/null) || return 1
            case "$flags" in ''|*[!0-7]*) return 1;; esac
            [ "${#flags}" -le 10 ] || return 1
            value=$((0$flags))
            [ "$((value & 3))" -ne 0 ] || continue
            [ "$((value & 02000))" -ne 0 ] && has_word "$passwall_pids" "$p" || return 1
            bin=$(readlink "${dir%/fd}/exe" 2>/dev/null) || return 1
            case "${bin##*/}" in xray|sing-box) ;; *) return 1;; esac
            config=$(proc_config "$p")
            case "$config" in "$passwall_tmp"/*.json) ;; *) return 1;; esac
            [ "$FS${config%/*}" = "${path%/*}" ] || return 1
            [ "$p" != "$core_pid" ] || [ "$(stat_start "$p")" = "$core_start" ] || return 1
            found=1
        done
    done
    [ "$found" = 1 ]
}

log_authorized() {
    [ "$passwall_log_manage" = 1 ] && [ ! -e "$PAUSED" ] && [ ! -d "$LIFECYCLE" ] &&
        awk -F= '$1=="passwall_log_manage" && $2~/^[01]$/ && NF==2 {on=$2} END {exit on!=1}' "$CONFIG"
}

# 先固定 inode，随后仅截断指向该普通文件的 proc 描述符，不按名字重开日志。
trim_passwall_log() (
    local path="$1" identity="$2" actual dir
    dir=${path%/*}
    while [ "$dir" != "$FS/tmp" ]; do
        check_directory "$dir" legacy 2>/dev/null || exit 1
        dir=${dir%/*}
    done
    exec 6<"$path" || exit 1
    [ -f /proc/self/fd/6 ] || exit 1
    actual=$(stat -Lc '%d:%i:%u:%h' /proc/self/fd/6 2>/dev/null) || exit 1
    [ "$actual" = "$identity:0:1" ] || exit 1
    log_append_writers "$path" && log_metadata "$path" &&
        [ "$log_bytes" -ge "$before" ] &&
        [ "$log_dev:$log_inode" = "$identity" ] && log_authorized || exit 1
    printf "%s" "" > /proc/self/fd/6
)

log_inventory() {
    local root="$FS$passwall_tmp" path count=0 rows= log_dev log_inode log_uid log_links log_mode log_bytes log_blocks
    log_skipped=0 log_total=0 log_rows= log_rejected=
    [ "$profile" != unknown ] && [ -n "$passwall_tmp" ] || return 0
    tmp_dev=$(stat -c '%d' "$FS/tmp" 2>/dev/null) || return 0
    for path in "$root"/*.log "$root"/acl/*/*.log "$root"/acl/*/*/*.log; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        count=$((count + 1))
        if [ "$count" -gt 128 ]; then log_skipped=$((log_skipped+1)); break; fi
        case "${path#"$FS"}" in *[!A-Za-z0-9_./-]*) log_skipped=$((log_skipped+1)); continue;; esac
        if ! log_metadata "$path"; then
            log_skipped=$((log_skipped+1))
            if [ "$log_skipped" -le 3 ]; then log_rejected="$log_rejected ${path#"$FS"}"; fi
            continue
        fi
        log_total=$((log_total + log_bytes))
        rows="${rows}${log_bytes} ${log_dev}:${log_inode} ${path}
"
    done
    if [ "$count" -le 128 ] && [ -n "$rows" ]; then
        log_rows=$(printf '%s' "$rows" | sort -nr)
    fi
}

protect_logs() {
    local log_total log_skipped log_rows log_rejected tmp_dev before id path log_dev log_inode log_uid log_links log_mode log_bytes log_blocks
    local max_file=$((passwall_log_file_mib*1048576)) max_total=$((passwall_log_total_mib*1048576))
    local released after before_blocks status=仅报告 limits=0 failures=0 attempts=0
    log_inventory
    if log_authorized; then status=已授权; fi
    while read -r before id path; do
        [ -n "$path" ] || continue
        [ "$before" -gt "$max_file" ] || [ "$log_total" -gt "$max_total" ] || continue
        limits=$((limits+1))
        [ "$status" = 已授权 ] || continue
        attempts=$((attempts+1))
        [ "$attempts" -le 4 ] || { failures=$((failures+1)); continue; }
        if log_metadata "$path" && [ "$log_dev:$log_inode" = "$id" ]; then
            before=$log_bytes before_blocks=$log_blocks
            if trim_passwall_log "$path" "$id"; then
                after=未知 released=未知
                if log_metadata "$path" && [ "$log_dev:$log_inode" = "$id" ]; then
                    after=$log_bytes released=$(((before_blocks-log_blocks)*512))
                    [ "$released" -ge 0 ] || released=0
                    log_total=$((log_total-before+after))
                fi
                log_event "PassWall 日志 ${path#"$FS"} 截断前=${before}B 后=${after}B 释放块空间=${released}B"
                continue
            fi
        fi
        failures=$((failures+1))
    done <<EOF_LOGS
$log_rows
EOF_LOGS
    printf 'PassWall 日志 %s｜可核验容量 %s B｜超限候选 %s｜未清理超限 %s｜未核验 %s%s\n' \
        "$status" "$log_total" "$limits" "$failures" "$log_skipped" "$log_rejected"
}

resource_check() {
    local usage available lgbytes active report
    usage=$(tmp_usage)
    available=$(awk '/^MemAvailable:/ {print $2; exit}' "$FS/proc/meminfo" 2>/dev/null)
    lgbytes=$(wc -c "$STATE"/events.log* 2>/dev/null | awk 'END {print $1}')
    active=未知
    if [ "$(stat_start "$$")" = "$daemon_start" ]; then active=正常; fi
    report=$(protect_logs)
    write_state resources "资源 /tmp 剩余KiB及使用率% ${usage:-未知}｜可用内存 ${available:-未知} KiB｜LiveGuard 日志 ${lgbytes:-0} B｜守护标识 $active" "$report"
}
