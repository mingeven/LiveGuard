#!/bin/sh
# 自包含发布脚本入口，由 scripts/build-release.sh 注入 payload。
ROOT=''
FS="$ROOT"
export LC_ALL=C
umask 077
STATE="$ROOT/tmp/liveguard-v01"
BIN="$ROOT/usr/sbin/liveguard"
SERVICE="$ROOT/etc/init.d/liveguard"
INIT="$SERVICE"
CONF="$ROOT/etc/liveguard.conf"
PAUSED="$ROOT/etc/liveguard.paused"
LIFECYCLE="$ROOT/tmp/liveguard-v01.lifecycle"
STAGE=
MUTATED=0 NEW_ENABLE=0 NEW_START=0 PHASE=体检
SUCCESS=0
OLD=0
OLD_ENABLED=0
OLD_RUNNING=0
HAVE_FLOCK=0
LEGACY_BIN="$ROOT/usr/bin/liveguard"
LEGACY=
LEGACY_STOP_REQUESTED=0
LEGACY_RETIRED=0
LEGACY_BACKUP=''
LEGACY_CHILDREN=''
LEGACY_PAUSE_CREATED=''

say() { printf '%s\n' "$*"; }
die() {
    say "$*" >&2
    if [ "$MUTATED" = 1 ] || [ "$LEGACY_STOP_REQUESTED" = 1 ]; then say "阶段 $PHASE。"; say '安装结果 失败，开始回滚本次安装。' >&2
    else say '安装结果 安全停止。' >&2; fi
    exit 1
}

make_private_temp() {
    local prefix="$1" path suffix
    if ! path=$(mktemp -d "$prefix.XXXXXX" 2>&1); then
        directory_error "$prefix.XXXXXX" "${path:-mktemp 无输出}" '普通目录，UID=0，权限=0700' 'mktemp -d 创建失败'
        return 1
    fi
    suffix=${path#"$prefix."}
    if [ "$path" = "$suffix" ] || [ "${#suffix}" -ne 6 ]; then
        suffix=
    fi
    case "$suffix" in
        ''|*[!a-zA-Z0-9]*)
            directory_error "$prefix.XXXXXX" "${path:-<空>}" '模板指定的目录，UID=0，权限=0700' 'mktemp 返回的路径与模板不符'
            return 1;;
    esac
    check_directory "$path" private && printf '%s\n' "$path"
}

place() {
    local source="$1" target="$2" mode="$3" temp
    temp=$(mktemp "$target.lg.XXXXXX") || return 1
    if ! cp "$source" "$temp" || ! chmod "$mode" "$temp" || ! mv -f "$temp" "$target"; then
        rm -f "$temp"
        return 1
    fi
}
service() { "$SERVICE" "$@" 9>&-; }
ready() { [ -x "$BIN" ] && "$BIN" internal-ready; }
wait_ready() {
    local i
    for i in 1 2 3 4 5 6 7 8; do
        ready && return 0
        sleep 1
    done
    return 1
}
wait_stop() {
    local i
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if /bin/sh "$STAGE/liveguard" internal-stopped &&
           [ "$(/bin/sh "$STAGE/liveguard" internal-process-count)" = 0 ] && ! ready; then return 0; fi
        sleep 1
    done
    return 1
}
rollback() {
    local current=0
    say '正在回滚 LiveGuard 文件和服务状态。'
    if [ "$NEW_ENABLE" = 1 ]; then
        [ ! -L "$SERVICE" ] && cmp -s "$SERVICE" "$STAGE/liveguard.init" || return 1
        if [ "$NEW_START" = 1 ]; then service stop >/dev/null 2>&1 || :; fi
        wait_stop || return 1
        service disable >/dev/null 2>&1 || :
        if service enabled >/dev/null 2>&1; then return 1; fi
    fi
    if [ "$OLD" = 1 ]; then
        undo_file "$BIN" "$STAGE/liveguard" "$STAGE/previous.bin" &&
            undo_file "$SERVICE" "$STAGE/liveguard.init" "$STAGE/previous.init" || return 1
        if service enabled >/dev/null 2>&1; then current=1; fi
        [ "$OLD_ENABLED" = "$current" ] || {
            [ "$OLD_ENABLED" = 1 ] || return 1
            service enable >/dev/null 2>&1 || :
            service enabled >/dev/null 2>&1 || return 1
        }
        if [ "$OLD_RUNNING" = 1 ]; then
            if ! ready; then
                wait_stop || return 1
                service start >/dev/null 2>&1 || :
            fi
            wait_ready && verify_instance && [ "$(/bin/sh "$STAGE/liveguard" internal-process-count)" = 1 ] || return 1
        else
            wait_stop || return 1
        fi
    else
        undo_file "$CONF" "$STAGE/liveguard.conf" "$STAGE/none" &&
            undo_file "$SERVICE" "$STAGE/liveguard.init" "$STAGE/none" &&
            undo_file "$BIN" "$STAGE/liveguard" "$STAGE/none" || return 1
    fi
    return 0
}
pending=
prev="$ROOT/etc/.lg20.previous"
save_previous() {
    say "备份 V$OLD_VERSION 程序、配置和服务状态"
    if [ -e "$prev" ] || [ -L "$prev" ];then
        check_directory "$prev" private && grep -qx LG20 "$prev/owner" &&
            (cd "$prev" && sha256sum -c sums) || die '原备份归属或校验异常'
    fi
    pending=$(make_private_temp "$ROOT/etc/lg.pending") || die '无法暂存备份'
    (
        cp -p "$BIN" "$pending/bin" &&
        cp -p "$SERVICE" "$pending/init" &&
        cp -p "$CONF" "$pending/conf" &&
        cp "$STAGE/previous.state" "$pending/state" &&
        sha256sum < "$STAGE/liveguard" | awk '{print "target="$1}' >> "$pending/state" &&
        sha256sum < "$STAGE/liveguard.init" | awk '{print "service="$1}' >> "$pending/state" &&
        cd "$pending" &&
        echo LG20 > owner &&
        restore_payload &&
        sha256sum bin init conf state owner restore > sums &&
        sha256sum -c sums
    ) || die '无法校验回滚备份'
}
commit_previous() {
    [ -n "$pending" ] || return 0
    if [ -d "$prev" ];then
        mv "$prev" "$pending.old" || die '备份更新失败'
    fi
    mv "$pending" "$prev" || die '备份提交失败'
    SUCCESS=1
    if [ -d "$pending.old" ];then
        for name in owner sums restore bin init conf state;do rm -f "$pending.old/$name";done
        rmdir "$pending.old" || say "保留额外文件 $pending.old"
    fi
    pending=
}
finish() {
    local rc="$?"
    trap - EXIT HUP INT TERM
    if [ "$SUCCESS" = 0 ] && [ "$LEGACY_STOP_REQUESTED" = 1 ]; then
        if legacy_restore; then
            say "已恢复旧版 LiveGuard 状态，备份保留在 $LEGACY_BACKUP。"
        else
            make_recovery || { say '恢复脚本生成失败，请勿执行残缺脚本。' >&2; rm -f "$STAGE/recover.sh"; }
            legacy_report >&2
            STAGE='' 
            rc=1
        fi
    elif [ "$SUCCESS" = 0 ] && [ "$MUTATED" = 1 ]; then
        if ! rollback; then
            say "回滚未全部完成。临时备份保留在 $STAGE，请检查服务。" >&2
            STAGE=
        fi
    fi
    if [ -n "$pending" ];then
        if [ -d "$pending.old" ] && [ ! -e "$prev" ];then mv "$pending.old" "$prev";fi
        [ ! -d "$pending" ] || rm -rf "$pending"
    fi
    legacy_unpause || { say "请核对未清除的本次暂停标记 $LEGACY_PAUSE_CREATED。" >&2; rc=1; }
    if [ -n "$STAGE" ]; then rm -rf "$STAGE"; fi
    rmdir "$LIFECYCLE" 2>/dev/null || :
    exit "$rc"
}

detect_install() {
    local candidate
    OLD=0 OLD_VERSION= UNKNOWN_OWNERSHIP=0
    for candidate in "$BIN" "$SERVICE" "$CONF" "$PAUSED"; do
        if [ -L "$candidate" ]; then UNKNOWN_OWNERSHIP=1; fi
    done
    if [ "$UNKNOWN_OWNERSHIP" = 1 ]; then return; fi
    if [ -e "$BIN" ] || [ -e "$SERVICE" ] || [ -e "$CONF" ] || [ -e "$PAUSED" ]; then
        OLD_VERSION=$(installed_version)
        if known_service && [ -x "$BIN" ] && [ -x "$SERVICE" ] && [ -n "$OLD_VERSION" ] &&
           [ -f "$CONF" ] && grep -Fqx '# LiveGuard owned configuration' "$CONF" &&
           { [ ! -e "$PAUSED" ] || { [ -f "$PAUSED" ] && grep -Fqx 'LiveGuard pause' "$PAUSED"; }; }; then
            OLD=1
        else
            UNKNOWN_OWNERSHIP=1
        fi
    fi
}

installer_main() {
    local mode="$MODE_DEFAULT" check_only=0 candidate initial_version lock_error
    installer_path=
    if [ -f "$0" ]; then
        installer_path=$(readlink -f "$0" 2>/dev/null) ||
            installer_path=$(cd -P "$(dirname "$0")" && printf '%s/%s\n' "$(pwd -P)" "${0##*/}")
    fi
    case "$#:${1:-}" in
        0:) ;;
        1:--upgrade) mode=upgrade;;
        1:--check) check_only=1;;
        1:--migrate-legacy) mode=legacy;;
        *) die '用法 sh install.sh [--check|--migrate-legacy] 或 sh upgrade.sh';;
    esac
    case "$mode" in
        install) say '当前安装模式：全新安装';;
        legacy) say '当前安装模式：历史迁移';;
        upgrade) say '当前安装模式：新版升级';;
    esac
    [ "$(id -u)" = 0 ] || die '请在软路由上用 root 安装。'
    [ -r "$ROOT/etc/rc.common" ] && [ -r "$ROOT/etc/openwrt_release" ] &&
        [ -x "$ROOT/sbin/procd" ] && [ -d "$ROOT/usr/sbin" ] &&
        [ -d "$ROOT/etc/init.d" ] || die '未确认 OpenWrt procd 环境。'
    [ "$(uname -s)" = Linux ] || die '此包用于 OpenWrt 系列 Linux 软路由。'

    detect_install
    legacy_detect
    preflight
    if [ "$mode" = legacy ]; then
        [ -n "$LEGACY" ] || die '历史脚本和服务指纹无法核对，保留原文件及运行现场。'
        [ -z "$(legacy_other_conflicts "$HISTORY")" ] || die '发现其他历史活动冲突，保留现场。'
        legacy_prepare
        say "已确认授权迁移 LiveGuard V$LEGACY。"
    else
        if [ "$UNKNOWN_OWNERSHIP" = 1 ] && [ -n "$LEGACY" ]; then
            die "已识别历史 LiveGuard V$LEGACY，原服务保留。普通安装不迁移旧版，详见授权迁移说明。"
        fi
        [ "$UNKNOWN_OWNERSHIP" = 0 ] ||
            die "发现无法确认归属的历史 LiveGuard 文件。请核对 $BIN、$SERVICE、$CONF 及暂停标记。"
        if audit_blocked "$HISTORY"; then
            die '活动历史脚本可能并行修改网络。请按迁移说明人工核对，已保留原文件。'
        fi
    fi
    space_ok
    if [ "$check_only" = 1 ]; then say '体检结束 本次只读检查。'; return 0; fi
    if [ "$mode" = upgrade ] && [ "$OLD" = 0 ]; then
        die '需要先安装 LiveGuard，或使用当前版本的 install.sh。'
    fi
    initial_version="$OLD/$OLD_VERSION"
    if [ "$OLD" = 1 ] && [ "$OLD_VERSION" != "$RELEASE" ] && [ "$mode" != upgrade ]; then
        die "已识别 V$OLD_VERSION。使用 upgrade.sh 或 liveguard update 明确授权迁移。"
    fi

    if ! lock_error=$(mkdir "$LIFECYCLE" 2>&1); then
        directory_error "$LIFECYCLE" "${lock_error:-mkdir 无输出}" '锁路径空闲且可创建' '无法取得安装锁'
        die '无法取得安装锁。'
    fi
    trap finish EXIT
    trap 'exit 1' HUP INT TERM
    check_directory "$LIFECYCLE" private && private_directory "$STATE" || die '无法安全初始化 LiveGuard 临时目录。'
    if command -v flock >/dev/null 2>&1; then
        HAVE_FLOCK=1
        exec 9>>"$STATE/operate.lock" || die '无法打开维护锁。'
        flock -n 9 || die '已经有恢复或维护操作在执行。'
    else
        exec 9>/dev/null || die '无法初始化文件描述符。'
    fi
    detect_install
    if [ "$mode" = legacy ]; then
        legacy_prepare
        [ -z "$(legacy_other_conflicts "$(maintenance_audit "$$" "$installer_path")")" ] ||
            die '发现新的活动冲突，保留现场。'
    else
        [ "$UNKNOWN_OWNERSHIP" = 0 ] && [ "$initial_version" = "$OLD/$OLD_VERSION" ] ||
            die '持久文件在体检后发生变化，请重新安装。'
    fi
    space_plan
    space_ok
    STAGE=$(make_private_temp "$ROOT/tmp/liveguard-stage") || die '无法建立安装暂存目录。'
    payload || die '发布文件不完整。'
    for candidate in liveguard liveguard.init liveguard.conf; do
        [ -s "$STAGE/$candidate" ] || die '发布文件缺失。'
    done
    for candidate in liveguard liveguard.init; do
        /bin/sh -n "$STAGE/$candidate" || die '发布脚本语法检查失败。'
    done
    [ "$(/bin/sh "$STAGE/liveguard" version)" = "LiveGuard V$RELEASE 测试版" ] ||
        die '发布版本与核心版本不一致。'
    [ "$(( $(file_bytes "$STAGE/liveguard") + $(file_bytes "$STAGE/liveguard.init") + $(file_bytes "$STAGE/liveguard.conf") ))" = "$PAYLOAD_BYTES" ] ||
        die '发布文件尺寸与清单不一致。'

    if [ "$mode" = legacy ]; then
        legacy_retire
    elif [ "$OLD" = 1 ]; then
        OLD_CONF_DIGEST=$(snapshot_digest < "$CONF") || die "无法核对已有配置。"
        if cmp -s "$BIN" "$STAGE/liveguard" && cmp -s "$SERVICE" "$STAGE/liveguard.init" &&
           service enabled >/dev/null 2>&1 && ready; then
            postflight
            SUCCESS=1
            say "安装结果 已运行并启用，保留 V$RELEASE 当前实例。"
            return 0
        fi
        if [ "$mode" = install ] && { ! cmp -s "$BIN" "$STAGE/liveguard" || ! cmp -s "$SERVICE" "$STAGE/liveguard.init"; }; then
            die '已安装文件与发布包不一致。请使用 upgrade.sh 明确授权替换。'
        fi
        cp -p "$BIN" "$STAGE/previous.bin" && cp -p "$SERVICE" "$STAGE/previous.init" || die '无法保存旧版本。'
        if service enabled >/dev/null 2>&1; then OLD_ENABLED=1; fi
        if ready; then
            OLD_RUNNING=1
            verify_instance || die '旧版 procd 实例无法确认，禁止替换。'
        fi
        if [ "$OLD_RUNNING" = 0 ] && [ "$(/bin/sh "$STAGE/liveguard" internal-process-count)" != 0 ]; then
            die '旧守护进程存在，但无法核对其就绪身份。'
        fi
        printf 'enabled=%s
running=%s
' "$OLD_ENABLED" "$OLD_RUNNING" > "$STAGE/previous.state" ||
            die '无法保存旧版启动状态。'
        if ! cmp -s "$STAGE/liveguard" "$BIN";then save_previous;fi
        say "迁移计划 V$OLD_VERSION 至 V$RELEASE｜旧自启 $OLD_ENABLED｜旧运行 $OLD_RUNNING。"
        MUTATED=1 PHASE=升级停服
        if [ "$OLD_RUNNING" = 1 ]; then service stop >/dev/null 2>&1 || :; fi
        wait_stop || die '旧版 LiveGuard 尚未停止，原持久文件和自启状态保留。'
        MUTATED=1
        service disable >/dev/null 2>&1 && ! service enabled >/dev/null 2>&1 ||
            die '无法确认旧版自启已禁用。'
    fi
    /bin/sh "$STAGE/liveguard" internal-stopped || die 'procd 未确认服务空闲，禁止写入。'
    MUTATED=1 PHASE=写入文件; say 写入文件
    place "$STAGE/liveguard" "$BIN" 755 && place "$STAGE/liveguard.init" "$SERVICE" 755 ||
        die '写入持久文件失败。'
    if [ "$OLD" = 0 ]; then
        place "$STAGE/liveguard.conf" "$CONF" 600 || die '写入默认设置失败。'
    fi
    PHASE=启用新版 NEW_ENABLE=1
    service enable >/dev/null 2>&1 && service enabled >/dev/null 2>&1 || die '无法启用开机自启动。'
    PHASE=启动新版 NEW_START=1; say 启动新版
    service start >/dev/null 2>&1 && wait_ready || die 'procd 启动后未收到 LiveGuard 就绪信号。'
    PHASE=启动后验收; say 启动后验收
    postflight
    legacy_unpause || die "无法解除本次旧版暂停标记。"
    commit_previous
    SUCCESS=1
    say "安装结果 成功｜V$RELEASE 本机安装验收通过。"
}
