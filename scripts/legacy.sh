# 历史安装器与补丁已人工核对。只接受完整脚本和 init 的已知字节组合。
legacy_detect() {
    local pair
    LEGACY= LEGACY_ARG= LEGACY_START=
    for pair in "$LEGACY_BIN" "$SERVICE"; do
        [ -f "$pair" ] && [ ! -L "$pair" ] && [ -x "$pair" ] || return 0
    done
    have sha256sum || return 0
    pair=$(legacy_hash "$LEGACY_BIN")/$(legacy_hash "$SERVICE")
    case "$pair" in
        0b18509a467d35b75629e9d17289edfb539b86d2f84fb4671edd487fead3e77e/74d38fcf6f6a7e4f85b5378215583b64ee17d0e46c23da9181dac7697a9aa0ee)
            LEGACY=3.0 LEGACY_START=18;;
        c708691fbdb52f7582382aa6ae848ed76c2f5ba3c3427a00f82462403bcbe7bf/4aa87eea6ca1a166c72dd48d41b4f373b06f0ba91e57ad34dc2b5c2703bac11f)
            LEGACY=5.0 LEGACY_START=95 LEGACY_ARG=run;;
        db19e14deaa97d51c08b1fb77314c7074e6b1b020639ea5da88ca8094247cfd8/4aa87eea6ca1a166c72dd48d41b4f373b06f0ba91e57ad34dc2b5c2703bac11f)
            LEGACY=5.1 LEGACY_START=95 LEGACY_ARG=run;;
    esac
    LEGACY_SIGNATURE=$pair
}
legacy_hash() {
    local out
    out=$(sha256sum < "$1") || return 1
    printf '%s\n' "${out%% *}"
}
# 只从 /proc 取身份。stat 的 comm 可含空格和右括号。
legacy_stat() {
    local line
    IFS= read -r line 2>/dev/null < "$ROOT/proc/$1/stat" || return 1
    [ "${line%% *}" = "$1" ] || return 1
    set -- ${line##*) }
    [ "$#" -ge 20 ] || return 1
    case "$2:${20}" in :*|*:|*[!0-9:]*) return 1;; esac
    LS_STATE=$1 LS_PARENT=$2 LS_START=${20}
}
legacy_processes() {
    local p pid args arg pp exe start state
    [ -r "$ROOT/proc/1/cmdline" ] || return 1
    for p in "$ROOT"/proc/[0-9]*/cmdline; do
        pid=${p%/cmdline}; pid=${pid##*/}
        if ! args=$(tr '\000' '\n' 2>/dev/null < "$p"); then
            [ ! -d "${p%/cmdline}" ] && continue
            say "PID $pid cmdline 不可读。" >&2
            return 1
        fi
        case "$args" in *liveguard*) ;; *) continue;; esac
        arg=$(printf '%s\n' "$args" | awk '
            NR==1 {cmd=$0; sub(/^.*\//,"",cmd); pos=1}
            NR==2 && cmd=="busybox" {cmd=$0; pos=2}
            NR==pos && cmd~/^(grep|fgrep|cat|cmp|stat|ls|readlink|sha256sum|wc|cp|head|tail)$/ {ignored=1; exit}
            NR==pos+1 && cmd~/^(sh|ash|bash)$/ && $0=="-s" {ignored=1; exit}
            NR==pos+1 && cmd~/^(sh|ash|bash)$/ && $0=="-c" {shell=1}
            shell && NR==pos+2 && index($0,"/usr/bin/liveguard") {ambiguous=1}
            !found && !shell && ($0=="/usr/bin/liveguard" || $0=="liveguard" ||
                 (substr($0,1,1)!="/" && $0~/\/liveguard$/)) {
                found=NR
                if ($0!="/usr/bin/liveguard" || NR!=pos+1 || cmd!~/^(sh|ash|bash)$/) ambiguous=1
                next
            }
            found && NR==found+1 {arg=$0}
            END {
                if (ignored) exit
                if (ambiguous) print "unknown"
                else if (found) print (NR==found?"none":(NR==found+1 && arg=="run"?"run":"other"))
            }') || return 1
        [ -n "$arg" ] || continue
        if legacy_stat "$pid"; then
            case "$LS_STATE" in Z|X|x) continue;; esac
            start=$LS_START state=$LS_STATE pp=$LS_PARENT
        else
            [ -e "$p" ] || continue
            start=? state=? pp=? arg=unknown
        fi
        exe=$(readlink "$ROOT/proc/$pid/exe" 2>/dev/null) || exe=?
        case "$exe" in /bin/busybox|/bin/sh|/bin/ash|/bin/bash|/usr/bin/busybox) ;; *) arg=unknown;; esac
        [ "$(awk '$1=="PPid:" {print $2; exit}' "$ROOT/proc/$pid/status" 2>/dev/null)" = "$pp" ] || arg=unknown
        [ -e "$p" ] || continue
        [ "$(stat_start "$pid")" = "$start" ] || arg=unknown
        case "$exe" in *[!A-Za-z0-9_./-]*) exe=unknown;; esac
        printf '%s %s %s %s %s %s\n' "$pid" "$pp" "$arg" "$start" "$state" "$exe"
    done
    return 0
}
legacy_service_state() {
    local reply rows root_pid command_path running evidence
    LEGACY_RUNNING=? LEGACY_ROOT= LEGACY_STATE_ERROR= LEGACY_TICKS=
    if ! reply=$(ubus -t 2 call service list '{"name":"liveguard"}' 2>/dev/null); then
        LEGACY_STATE_ERROR='无法查询 procd 中的旧版服务状态。'
        return 1
    fi
    if ! rows=$(legacy_processes); then
        LEGACY_STATE_ERROR='无法完成 /proc 中的旧版进程检查。'
        return 1
    fi
    evidence=$(printf '%s\n' "$rows" | awk 'NF {printf "PID %s PPID %s 类型 %s 启动 %s 状态 %s exe %s；",$1,$2,$3,$4,$5,$6}')
    if empty_service "$reply"; then
        if [ -z "$rows" ]; then LEGACY_RUNNING=0; return 0; fi
        LEGACY_STATE_ERROR="procd 已无旧服务登记，但 /proc 仍有旧版进程，$evidence"
        return 1
    fi
    root_pid=$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].pid' 2>/dev/null) || root_pid=
    command_path=$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].command[0]' 2>/dev/null) || command_path=
    running=$(jsonfilter -s "$reply" -e '@.liveguard.instances[*].running' 2>/dev/null) || running=
    LEGACY_STATE_ERROR="procd 与进程树无法对应。实例 PID ${root_pid:-无} running=${running:-未知}；/proc ${evidence:-无候选}。"
    case "$root_pid" in ''|0|*[!0-9]*) return 1;; esac
    [ "$command_path" = /usr/bin/liveguard ] && [ "$running" = true ] || return 1
    printf '%s\n' "$rows" | awk -v root="$root_pid" -v arg="${LEGACY_ARG:-none}" '
        NF!=6 || $2=="?" || $3!=arg {bad=1; next}
        {parent[$1]=$2}
        END {
            if (bad || !(root in parent) || parent[root] in parent) exit 1
            for(pid in parent) {
                current=pid
                for(depth=0; current!=root && current in parent && depth<32; depth++) current=parent[current]
                if (current!=root) exit 1
            }
        }' || return 1
    LEGACY_TICKS=$(printf '%s\n' "$rows" | awk -v r="$root_pid" '$1==r {print $4}')
    LEGACY_RUNNING=1 LEGACY_ROOT=$root_pid LEGACY_STATE_ERROR=
}
legacy_idle() {
    local lock entries
    LEGACY_RETAINED_LOCKS=
    for lock in "$ROOT/tmp/liveguard-v5/repair.lock" "$ROOT/tmp/liveguard-v5/rst.lock"; do
        [ -e "$lock" ] || [ -L "$lock" ] || continue
        if [ "$LEGACY_RUNNING" = 1 ]; then
            LEGACY_STATE_ERROR="旧版修复仍在运行或留有修复锁：${lock}。"
            return 1
        fi
        case "$LEGACY:${lock##*/}" in
            5.1:repair.lock|5.1:rst.lock|5.0:rst.lock) ;;
            *) LEGACY_STATE_ERROR="发现无法确认归属的旧版维护锁：${lock}。"; return 1;;
        esac
        # 旧脚本用 mkdir 上锁，正常退出时 rmdir。强停后只允许已核对的空目录留在原处。
        if ! check_directory "${lock%/*}" legacy || ! check_directory "$lock" legacy ||
           ! entries=$(ls -A "$lock" 2>/dev/null && printf /) || [ "$entries" != / ]; then
            LEGACY_STATE_ERROR="无法确认旧版维护锁是空的残留目录：${lock}。"
            return 1
        fi
        LEGACY_RETAINED_LOCKS="${LEGACY_RETAINED_LOCKS:+$LEGACY_RETAINED_LOCKS }$lock"
    done
    return 0
}
legacy_other_conflicts() {
    printf '%s\n' "$1" | awk -F'[|]' -v start="$LEGACY_START" '
        $1!="B" {next}
        $2=="运行" && index($3,"/usr/bin/liveguard (PID ")==1 {next}
        $2=="启用" && $3=="/etc/rc.d/S" start "liveguard (../init.d/liveguard)" {next}
        $2=="启用" && $3=="/etc/rc.d/S" start "liveguard (/etc/init.d/liveguard)" {next}
        {print}'
}
legacy_descendants() {
    local path pid
    [ -n "$LEGACY_ROOT" ] || return 0
    for path in "$ROOT"/proc/[0-9]*/stat; do
        pid=${path%/stat}; pid=${pid##*/}
        if ! legacy_stat "$pid"; then
            [ ! -d "${path%/stat}" ] && continue
            say "无法核实进程树 PID $pid 的 stat。" >&2
            printf 'incomplete\n'
            continue
        fi
        printf '%s %s %s\n' "$pid" "$LS_PARENT" "$LS_START"
    done | awk -v root="$LEGACY_ROOT" -v ticks="$LEGACY_TICKS" '
        NF!=3 {bad=1; next}
        {parent[$1]=$2; start[$1]=$3}
        END {
            if (bad || !(root in parent) || start[root]!=ticks) exit 1
            for(pid in parent) {
                current=pid
                for(depth=0; current!=root && current in parent && depth<32; depth++) current=parent[current]
                if (current==root) print pid ":" start[pid]
            }
        }'
}
legacy_descendants_gone() {
    local selected pid
    for selected in $LEGACY_CHILDREN; do
        pid=${selected%:*}
        if ! legacy_stat "$pid"; then
            [ ! -d "$ROOT/proc/$pid" ] && continue
            LEGACY_STATE_ERROR="旧工作进程 PID $pid 的 stat 不可读。"
            return 1
        fi
        [ "$LS_START" = "${selected#*:}" ] || continue
        case "$LS_STATE" in Z|X|x) continue;; esac
        LEGACY_STATE_ERROR="旧工作进程 PID $pid PPID $LS_PARENT 启动 $LS_START 状态 $LS_STATE 尚未退出。"
        return 1
    done
    return 0
}
legacy_pause() {
    local pause_path="$ROOT/tmp/liveguard-v5/paused"
    [ "$LEGACY_START" = 95 ] && [ "$LEGACY_WAS_RUNNING" = 1 ] || return 0
    check_directory "${pause_path%/*}" legacy || return 1
    [ ! -L "$pause_path" ] || return 1
    if [ ! -e "$pause_path" ]; then
        (set -C; printf 'LiveGuard migration %s\n' "$$" > "$pause_path") || return 1
        LEGACY_PAUSE_CREATED=$pause_path
    else
        [ -f "$pause_path" ] || return 1
    fi
}
legacy_unpause() {
    [ -n "$LEGACY_PAUSE_CREATED" ] || return 0
    [ ! -L "$LEGACY_PAUSE_CREATED" ] && grep -Fqx "LiveGuard migration $$" "$LEGACY_PAUSE_CREATED" &&
        rm -f "$LEGACY_PAUSE_CREATED" || return 1
    LEGACY_PAUSE_CREATED=
}
legacy_wait() {
    local i target="$1"
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if legacy_service_state && [ "$LEGACY_RUNNING" = "$target" ] &&
           { [ "$target" = 1 ] || legacy_descendants_gone; }; then return 0; fi
        sleep 1
    done
    say "等待旧服务超时，目标运行=$target，实际=$LEGACY_RUNNING，${LEGACY_STATE_ERROR:-PID $LEGACY_ROOT 启动 $LEGACY_TICKS}。" >&2
    return 1
}
legacy_prepare() {
    local before="$LEGACY/$LEGACY_SIGNATURE" rc_link
    legacy_detect
    [ "$before" = "$LEGACY/$LEGACY_SIGNATURE" ] && [ -n "$LEGACY" ] || die '旧脚本在体检后发生变化。'
    [ ! -e "$BIN" ] && [ ! -L "$BIN" ] && [ ! -e "$PAUSED" ] && [ ! -L "$PAUSED" ] ||
        die '新版程序或暂停文件占用目标，保留现场。'
    [ ! -L "$CONF" ] && { [ ! -e "$CONF" ] || [ -f "$CONF" ]; } ||
        die '旧配置路径不能安全备份。'
    if [ "$LEGACY" = 3.0 ]; then
        [ -f "$CONF" ] && [ "$(legacy_hash "$CONF")" = 5976db6ea2d9b000e158f7c2f24609c0cfc277914b836c6fc6058155e17c4927 ] &&
            [ ! -L "$ROOT/etc/liveguard-ipv4.nft" ] && [ -f "$ROOT/etc/liveguard-ipv4.nft" ] &&
            [ "$(legacy_hash "$ROOT/etc/liveguard-ipv4.nft")" = 223bf5633a5f696bd9f04500965e14326f1728ff18db3945aa892bf76fbfb28b ] ||
            die 'V3.0 会读取配置和 IPv4 规则文件，现场文件与已审阅样本不一致。'
    fi
    legacy_service_state && legacy_idle || die "$LEGACY_STATE_ERROR"
    for rc_link in "$ROOT"/etc/rc.d/[SK]*liveguard; do
        [ -e "$rc_link" ] || [ -L "$rc_link" ] || continue
        case "${rc_link##*/}" in "S${LEGACY_START}liveguard"|K10liveguard) ;; *) die "不明旧版开机链接 $rc_link。";; esac
        case "$(readlink "$rc_link" 2>/dev/null)" in ../init.d/liveguard|/etc/init.d/liveguard) ;; *) die "不明旧版开机链接 $rc_link。";; esac
    done
    ORIG_ROOT=$LEGACY_ROOT ORIG_TICKS=$LEGACY_TICKS
    ORIG_LINKS=$(legacy_links) || die '无法核对旧版启动项。'
    LEGACY_WAS_RUNNING=$LEGACY_RUNNING
    LEGACY_ENABLED=0
    if service enabled >/dev/null 2>&1; then LEGACY_ENABLED=1; fi
    if [ -L "$ROOT/etc/rc.d/S${LEGACY_START}liveguard" ]; then
        [ "$LEGACY_ENABLED" = 1 ] || die '旧版启动链接与服务状态不一致。'
    else
        [ "$LEGACY_ENABLED" = 0 ] || die '旧版自启缺少启动链接。'
    fi
}
legacy_retire() {
    legacy_prepare
    say "原始状态 V$LEGACY 运行=$LEGACY_WAS_RUNNING 自启=$LEGACY_ENABLED PID=${ORIG_ROOT:-无} 启动=${ORIG_TICKS:-无}"
    LEGACY_BACKUP=$(make_private_temp "$ROOT/etc/liveguard-legacy") || die '无法创建旧版备份。'
    cp -p "$LEGACY_BIN" "$LEGACY_BACKUP/legacy.bin" && cp -p "$SERVICE" "$LEGACY_BACKUP/legacy.init" ||
        die "无法备份旧版；已写入内容保留在 $LEGACY_BACKUP。"
    if [ -f "$CONF" ]; then cp -p "$CONF" "$LEGACY_BACKUP/legacy.conf" || die '无法备份旧配置。'; fi
    printf 'version=%s\nenabled=%s\nrunning=%s\n' "$LEGACY" "$LEGACY_ENABLED" "$LEGACY_WAS_RUNNING" > "$LEGACY_BACKUP/state" ||
        die '无法记录旧版状态。'
    printf '%s\n' "$ORIG_LINKS" > "$LEGACY_BACKUP/links" || die '无法记录开机链接。'
    PHASE=已备份
    say "已备份 LiveGuard V$LEGACY 至 $LEGACY_BACKUP。"
    legacy_service_state && legacy_idle || die "$LEGACY_STATE_ERROR"
    [ "$LEGACY_RUNNING" = "$LEGACY_WAS_RUNNING" ] &&
        [ "$(legacy_hash "$LEGACY_BIN")/$(legacy_hash "$SERVICE")" = "$LEGACY_SIGNATURE" ] ||
        die '旧版状态在备份后变化，安全停止。'
    if [ "$LEGACY_WAS_RUNNING" = 0 ]; then
        say '已确认旧版 LiveGuard 停止，继续处理旧版开机项。'
        if [ -n "$LEGACY_RETAINED_LOCKS" ]; then say "保留旧版空锁目录：$LEGACY_RETAINED_LOCKS"; fi
    fi
    legacy_files_match && [ "$(legacy_links)" = "$ORIG_LINKS" ] &&
        [ "$LEGACY_ROOT/$LEGACY_TICKS" = "$ORIG_ROOT/$ORIG_TICKS" ] || die '备份、启动项或 PID 身份变化。'
    legacy_pause || die '无法安全暂停已审阅的旧版守护。'
    LEGACY_CHILDREN=$(legacy_descendants) || die '无法捕获旧版进程树，保留现场。'
    legacy_service_state && legacy_idle && [ "$LEGACY_ROOT/$LEGACY_TICKS" = "$ORIG_ROOT/$ORIG_TICKS" ] ||
        die "停服前旧服务状态变化。$LEGACY_STATE_ERROR"
    legacy_protection_matches || die '停服前 IPv4 Only 基线已变化。'
    LEGACY_STOP_REQUESTED=1 PHASE=确认停服
    if [ "$LEGACY_WAS_RUNNING" = 1 ]; then service stop >/dev/null 2>&1 || :; fi
    legacy_wait 0 || die '旧进程尚未确认退出，保留旧文件及开机自启。'
    PHASE=旧服务已停止
    legacy_files_match && [ "$(legacy_links)" = "$ORIG_LINKS" ] || die '停服期间文件或启动项变化。'
    LEGACY_RETIRED=1
    if [ -n "$ORIG_LINKS" ]; then service disable >/dev/null 2>&1 || :; fi
    ! service enabled >/dev/null 2>&1 &&
        [ ! -L "$ROOT/etc/rc.d/S${LEGACY_START}liveguard" ] && [ ! -L "$ROOT/etc/rc.d/K10liveguard" ] ||
        die '无法确认已禁用旧版开机启动。'
    legacy_service_state && legacy_idle || die "$LEGACY_STATE_ERROR"
    [ "$LEGACY_RUNNING" = 0 ] || die '禁用自启后仍检测到旧版进程，停止替换。'
    legacy_descendants_gone || die "$LEGACY_STATE_ERROR"
    legacy_protection_matches || die '停服后 IPv4 Only 基线已变化。'
    PHASE=旧自启已禁用
}
legacy_links() {
    local link target
    for link in "$ROOT/etc/rc.d/S${LEGACY_START}liveguard" "$ROOT/etc/rc.d/K10liveguard"; do
        if [ -L "$link" ]; then
            target=$(readlink "$link") || return 1
            printf '%s %s\n' "${link##*/}" "$target"
        elif [ -e "$link" ]; then return 1; fi
    done
    return 0
}
legacy_files_match() {
    [ ! -L "$SERVICE" ] && [ ! -L "$LEGACY_BIN" ] && [ ! -L "$CONF" ] && [ -x "$SERVICE" ] && [ -x "$LEGACY_BIN" ] &&
        [ "$(legacy_hash "$LEGACY_BIN")/$(legacy_hash "$SERVICE")" = "$LEGACY_SIGNATURE" ] &&
        cmp -s "$LEGACY_BACKUP/legacy.bin" "$LEGACY_BIN" && cmp -s "$LEGACY_BACKUP/legacy.init" "$SERVICE" || return 1
    if [ -f "$LEGACY_BACKUP/legacy.conf" ]; then cmp -s "$LEGACY_BACKUP/legacy.conf" "$CONF"
    else [ ! -e "$CONF" ]; fi
}
undo_file() {
    local path="$1" payload="$2" saved="$3" tmp
    RESTORE_ITEM="文件 $path"
    [ ! -L "$path" ] || return 1
    if [ -f "$saved" ]; then
        cmp -s "$saved" "$path" && return 0
    elif [ ! -e "$path" ]; then return 0; fi
    [ -f "$path" ] && cmp -s "$payload" "$path" || return 1
    if [ ! -f "$saved" ]; then rm -f "$path"; return; fi
    tmp=$(mktemp "$path.lg.XXXXXX") || return 1
    cp -p "$saved" "$tmp" && mv -f "$tmp" "$path" && cmp -s "$saved" "$path"
}
legacy_restore() {
    local actual link target dest current
    RESTORE_ITEM='旧文件与备份一致性'
    [ ! -L "$LEGACY_BIN" ] && cmp -s "$LEGACY_BACKUP/legacy.bin" "$LEGACY_BIN" || return 1
    if [ "$MUTATED" = 1 ] && { ! legacy_files_match || [ -e "$BIN" ] || [ -L "$BIN" ]; }; then
        RESTORE_ITEM='新版服务归属与退出'
        if [ "$NEW_ENABLE" = 1 ]; then
            [ ! -L "$SERVICE" ] && cmp -s "$STAGE/liveguard.init" "$SERVICE" || return 1
            if [ "$NEW_START" = 1 ]; then service stop >/dev/null 2>&1 || :; fi
            wait_stop || return 1
            RESTORE_ITEM='新版自启'
            service disable >/dev/null 2>&1 || :
            if service enabled >/dev/null 2>&1 || [ -L "$ROOT/etc/rc.d/S98liveguard" ] || [ -L "$ROOT/etc/rc.d/K12liveguard" ]; then return 1; fi
        fi
        legacy_wait 0 || return 1
        undo_file "$CONF" "$STAGE/liveguard.conf" "$LEGACY_BACKUP/legacy.conf" &&
            undo_file "$BIN" "$STAGE/liveguard" "$LEGACY_BACKUP/legacy.missing" &&
            undo_file "$SERVICE" "$STAGE/liveguard.init" "$LEGACY_BACKUP/legacy.init" || return 1
    fi
    RESTORE_ITEM='旧程序、服务和配置'
    legacy_files_match && [ ! -e "$BIN" ] && [ ! -L "$BIN" ] || return 1
    RESTORE_ITEM='旧版自启链接'
    if [ "$LEGACY_RETIRED" = 1 ]; then
        while read -r link target; do
            [ -n "$link" ] || continue
            dest="$ROOT/etc/rc.d/$link"
            if [ ! -L "$dest" ]; then [ ! -e "$dest" ] && ln -s "$target" "$dest" || return 1; fi
        done <<LG_LINKS
$ORIG_LINKS
LG_LINKS
    fi
    actual=$(legacy_links) && [ "$actual" = "$ORIG_LINKS" ] || return 1
    current=0
    if service enabled >/dev/null 2>&1; then current=1; fi
    [ "$current" = "$LEGACY_ENABLED" ] || return 1
    RESTORE_ITEM='旧守护与 procd 实际状态'
    # 重新取证。注销可能晚于停服命令，不能因一次失败直接跳过恢复。
    if [ "$LEGACY_WAS_RUNNING" = 1 ]; then
        if ! legacy_service_state || [ "$LEGACY_RUNNING" != 1 ]; then
            legacy_wait 0 || return 1
            RESTORE_ITEM='旧版启动前 IPv4 防护'
            legacy_protection_matches || return 1
            RESTORE_ITEM='旧版启动及 PID 验证'
            service start >/dev/null 2>&1 || :
        fi
    fi
    legacy_wait "$LEGACY_WAS_RUNNING" || return 1
    RESTORE_ITEM='迁移暂停标记'
    legacy_unpause || return 1
    RESTORE_ITEM='旧文件与最终状态'
    legacy_files_match && legacy_service_state && [ "$LEGACY_RUNNING" = "$LEGACY_WAS_RUNNING" ] &&
        [ "$(legacy_links)" = "$ORIG_LINKS" ] || return 1
    RESTORE_ITEM='IPv4 Only 防护表'
    legacy_protection_matches
}
legacy_report() {
    local enabled=? files=不一致
    if legacy_files_match; then
        files=已核对
        enabled=0
        if service enabled >/dev/null 2>&1; then enabled=1; fi
    fi
    legacy_service_state || :
    say "旧版恢复未全部完成。未恢复或未确认：$RESTORE_ITEM。阶段 $PHASE。旧文件 $files。"
    say "原始运行=$LEGACY_WAS_RUNNING 自启=$LEGACY_ENABLED；当前旧运行=$LEGACY_RUNNING 自启=$enabled PID=${LEGACY_ROOT:-无} $LEGACY_STATE_ERROR"
    say "备份 $LEGACY_BACKUP；现场 $STAGE。先执行以下只读核查，勿强杀、覆盖或重启路由器。"
    say "cat '$LEGACY_BACKUP/state' '$LEGACY_BACKUP/links'"
    say "ubus call service list '{\"name\":\"liveguard\"}'"
    say "ps w | grep '[l]iveguard'"
    say "nft list table ip6 liveguard_v5_ipv4only"
    say "ls -l /etc/rc.d/*liveguard /etc/init.d/liveguard /usr/bin/liveguard /usr/sbin/liveguard"
    if [ ! -s "$STAGE/recover.sh" ]; then say "恢复脚本不可用，保留现场，参阅 ROLLBACK.md。"; return; fi
    say "仅在核对备份及网络、排除其他维护后，按 ROLLBACK.md 重试本次回滚：sh '$STAGE/recover.sh'"
}
