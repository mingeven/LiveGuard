#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n "s/^VERSION='\([0-9.]*\)'$/\1/p" src/liveguard)
[ -n "$version" ]
out="releases/V$version"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
mkdir -p "$out"
sh scripts/runtime.sh | 
        awk 'NR>2 && /^[ \t]*(#|$)/ {next} {sub(/^[ \t]+/,""); print}' > "$temp/liveguard"
emit_recovery() {
    cat <<'LG_GENERATOR'
make_recovery() {
    local table_hash= conf_hash=
    if [ -f "$LEGACY_BACKUP/legacy.conf" ]; then conf_hash=$(legacy_hash "$LEGACY_BACKUP/legacy.conf") || return 1; fi
    if [ -n "$BASE_TABLE" ]; then table_hash=$(printf '%s' "$BASE_TABLE" | sha256sum) || return 1; fi
    {
        cat <<'LG_RESTORE_HEAD' || return 1
LG_GENERATOR
    sed '/^rollback()/,$d' scripts/installer.sh
    sed '/^is_ip()/,$d' src/observe.sh
    sed '/^legacy_prepare()/,$d' scripts/legacy.sh
    sed -n '/^legacy_links()/,$p' scripts/legacy.sh
    cat scripts/migrate-postflight.sh
    sed -n '/^verify_instance()/,/^}/p' scripts/preflight.sh
    cat <<'LG_GENERATOR'
LG_RESTORE_HEAD
        # 只序列化内部常量、受限路径、数字和已验证链接。绝不执行 state 文件。
        printf "%s\n" "STAGE='$STAGE' LEGACY_BACKUP='$LEGACY_BACKUP' LEGACY_SIGNATURE='$LEGACY_SIGNATURE'" \
            "LEGACY='$LEGACY' LEGACY_START='$LEGACY_START' LEGACY_ARG='$LEGACY_ARG' ORIG_LINKS='$ORIG_LINKS'" \
            "MUTATED=$MUTATED LEGACY_RETIRED=$LEGACY_RETIRED NEW_ENABLE=$NEW_ENABLE NEW_START=$NEW_START" \
            "LEGACY_WAS_RUNNING=$LEGACY_WAS_RUNNING LEGACY_ENABLED=$LEGACY_ENABLED LEGACY_CHILDREN='$LEGACY_CHILDREN'" \
            "CONF_HASH='$conf_hash' TABLE_HASH='$table_hash' PHASE=人工复核" || return 1
        cat <<'LG_RESTORE_TAIL' || return 1
LG_GENERATOR
    cat scripts/recover.sh
    cat <<'LG_GENERATOR'
LG_RESTORE_TAIL
    } > "$STAGE/recover.sh" && /bin/sh -n "$STAGE/recover.sh"
}
LG_GENERATOR
}
emit() {
    mode="$1"
    cat scripts/installer.sh src/observe.sh src/audit.sh scripts/preflight.sh scripts/legacy.sh scripts/migrate-postflight.sh
    sed -n '/^options()/,/^}/p; /^zone_networks()/,/^}/p; /^small_number()/,/^}/p' src/policy.sh
    emit_recovery
    echo "restore_payload() { cat > restore <<'LG_RESTORE_FILE'"
    cat scripts/restore.sh
    printf 'LG_RESTORE_FILE\n}\n'
    printf '\nPAYLOAD_BYTES=%s\n' "$(cat "$temp/liveguard" src/liveguard.init src/liveguard.conf | wc -c | awk '{print $1}')"
    printf 'PAYLOAD_SIZES="%s"\n' "$(wc -c < "$temp/liveguard" | tr -d ' ') $(wc -c < src/liveguard.init | tr -d ' ') $(wc -c < src/liveguard.conf | tr -d ' ')"
    printf "\nMODE_DEFAULT='%s'\nRELEASE='%s'\npayload() {\n" "$mode" "$version"
    printf "cat > \"\$STAGE/liveguard\" <<'LG_RUNTIME_EOF' || return 1\n"
    cat "$temp/liveguard"
    printf "LG_RUNTIME_EOF\ncat > \"\$STAGE/liveguard.init\" <<'LG_SERVICE_EOF' || return 1\n"
    cat src/liveguard.init
    printf "LG_SERVICE_EOF\ncat > \"\$STAGE/liveguard.conf\" <<'LG_CONF_EOF' || return 1\n"
    cat src/liveguard.conf
    printf "LG_CONF_EOF\n}\ninstaller_main \"\$@\"\n"
}
emit install > "$temp/install.sh"
emit upgrade > "$temp/upgrade.sh"
{
    printf "sh <<'LIVEGUARD_V01_INSTALL_EOF'\n"
    cat "$temp/install.sh"
    printf 'LIVEGUARD_V01_INSTALL_EOF\n'
} > "$temp/INSTALL.txt"
{
    printf '# LiveGuard V%s 离线授权迁移。请在维护窗口把全文粘贴到软路由的 root SSH。\n' "$version"
    printf '%s\n' '# 执行全文即授权现有安装器迁移通过指纹核对的历史 LiveGuard。' \
        '(' "    if sh -s -- --migrate-legacy <<'LIVEGUARD_V01_MIGRATE_EOF'"
    cat "$temp/install.sh"
    printf '%s\n' 'LIVEGUARD_V01_MIGRATE_EOF' '    then'
    printf '%s\n' '        :' 
    printf '%s\n' '    else' '        result=$?' \
        "        printf '%s\\n' '迁移未通过，请查看上方的安全停止或回滚结果。' >&2" \
        '        exit "$result"' '    fi' ')'
} > "$temp/INSTALL-MIGRATE.txt"
{
    printf "sh <<'LIVEGUARD_V01_UPGRADE_EOF'\n"
    cat "$temp/upgrade.sh"
    printf 'LIVEGUARD_V01_UPGRADE_EOF\n'
} > "$temp/INSTALL-UPGRADE.txt"
for name in install.sh upgrade.sh INSTALL.txt INSTALL-MIGRATE.txt INSTALL-UPGRADE.txt; do
    sh -n "$temp/$name"
    cp "$temp/$name" "$out/$name"
done
if [ "${LG_PUBLIC:-0}" = 1 ];then
    cp scripts/uninstall.sh "$out/uninstall.sh"
    python3 -B scripts/package.py "${CHANNEL:-rc}"
    exit
fi
cp releases/V2.0.2/INSTALL-UPGRADE.txt "$out/INSTALL-ROLLBACK.txt"
cp releases/V2.0.2/upgrade.sh "$out/rollback.sh"
cp scripts/uninstall.sh "$out/UNINSTALL.txt"
cp scripts/uninstall.sh "$out/uninstall.sh"
chmod 755 "$out/install.sh" "$out/upgrade.sh" "$out/uninstall.sh"
if [ -f docs/validation/TEST-REPORT.md ]; then
    sed -e "s@](V$version/@](evidence/@g" -e 's@](../COMPATIBILITY.md)@](COMPATIBILITY.md)@' \
        -e 's@](../QUICK-RECOVERY.md)@](QUICK-RECOVERY.md)@' \
        -e 's@](../issues/@](../../docs/issues/@' \
        -e "s@](DEVICE-$version.md)@](DEVICE.md)@" docs/validation/TEST-REPORT.md > "$out/TEST-REPORT.md"
fi
if [ -f docs/RELEASE-README.md ]; then
    cp docs/RELEASE-README.md "$out/README.md"
fi
cp docs/MIGRATION.md docs/ROLLBACK.md "$out/"
cp docs/COMPATIBILITY.md "$out/COMPATIBILITY.md"
sed 's@](../QUICK-RECOVERY.md)@](QUICK-RECOVERY.md)@' "docs/validation/DEVICE-$version.md" > "$out/DEVICE.md"
sed 's@](docs/issues/@](../../docs/issues/@g' CHANGELOG.md > "$out/CHANGELOG.md"
if [ -f docs/USER-GUIDE.md ]; then cp docs/USER-GUIDE.md "$out/USER-GUIDE.md"; fi
if [ -f docs/QUICK-RECOVERY.md ]; then
    sed "s@](validation/DEVICE-$version.md)@](DEVICE.md)@" docs/QUICK-RECOVERY.md > "$out/QUICK-RECOVERY.md"
fi
{
    printf "sh -s -- --check <<'LIVEGUARD_V2_PREFLIGHT'\n"
    cat "$temp/install.sh"
    printf 'LIVEGUARD_V2_PREFLIGHT\n'
} > "$out/CHECK-COMPAT.txt"
cp "$out/CHECK-COMPAT.txt" docs/CHECK-COMPAT.txt
python3 -B scripts/package.py
cp docs/SAFETY.md docs/PROTOCOL.md "$out/"
if [ -f distribution/TEST-REPORT.md ];then
    cp distribution/README.md distribution/TEST-REPORT.md "$out/"
fi
if [ -d "docs/validation/V$version" ]; then
    mkdir -p "$out/evidence"
    cp "docs/validation/V$version/"*.log "$out/evidence/"
    cp "docs/validation/V$version/plan.tsv" "$out/evidence/"
fi
(
    cd "$out"
    for file in *.sh *.md *.txt evidence/*.log evidence/*.tsv; do
        if [ -f "$file" ]; then shasum -a 256 "$file"; fi
    done > SHA256SUMS
)
