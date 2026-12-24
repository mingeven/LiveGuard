# 只重试原事务。脚本和状态位由失败现场生成，不从备份执行脚本。
[ "$(id -u)" = 0 ] && check_directory "$STAGE" private &&
    check_directory "$LEGACY_BACKUP" private && check_directory "$STATE" private || exit 1
mkdir "$LIFECYCLE" || exit 1
trap 'rmdir "$LIFECYCLE" 2>/dev/null || :' EXIT
exec 9>>"$STATE/operate.lock" || exit 1
if have flock; then flock -n 9 || exit 1; fi
[ "$(legacy_hash "$LEGACY_BIN")/$(legacy_hash "$LEGACY_BACKUP/legacy.init")" = "$LEGACY_SIGNATURE" ] || exit 1
if [ -n "$TABLE_HASH" ]; then
    BASE_TABLE=$(legacy_table) && [ "$(printf '%s' "$BASE_TABLE" | sha256sum)" = "$TABLE_HASH" ] || exit 1
fi
if [ ! -L "$SERVICE" ] && cmp -s "$LEGACY_BACKUP/legacy.init" "$SERVICE"; then
    NEW_START=0 NEW_ENABLE=0
elif [ "$NEW_ENABLE" = 1 ]; then
    reply=$(ubus -t 2 call service list '{"name":"liveguard"}') || exit 1
    empty_service "$reply" || { ready && verify_instance; } || exit 1
fi
if [ -f "$LEGACY_BACKUP/legacy.conf" ]; then
    [ "$(legacy_hash "$LEGACY_BACKUP/legacy.conf")" = "$CONF_HASH" ] || exit 1
else [ -z "$CONF_HASH" ] || exit 1; fi
if legacy_restore; then
    say '已核实旧版文件、自启及运行状态。保留现场与历史备份。'
else
    legacy_report
    exit 1
fi
