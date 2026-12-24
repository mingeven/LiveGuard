set -eu
umask 077
root=${PWD%/etc/.lg20.previous}
[ "$root/etc/.lg20.previous" = "$PWD" ]
b=$root/usr/sbin/liveguard
i=$root/etc/init.d/liveguard
c=$root/etc/liveguard.conf
lock=$root/tmp/liveguard-v01.lifecycle
mkdir "$lock" || exit 1
work=
dirty=0
svc() { "$i" "$@" 9>&-; }
stopped() {
    for n in 1 2 3 4 5 6 7 8;do
        "$b" internal-stopped && [ "$("$b" internal-process-count)" = 0 ] && return 0
        sleep 1
    done
    return 1
}
replace() (
    t=$(mktemp "$2.lg.XXXXXX") || exit 1
    trap 'rm -f "$t"' EXIT
    cp -p "$1" "$t" && mv -f "$t" "$2"
)
apply() {
    svc stop >/dev/null 2>&1 || :
    stopped && svc disable && replace "$1/bin" "$b" && replace "$1/init" "$i" && replace "$1/conf" "$c" || return 1
    if grep -qx enabled=1 "$1/state";then svc enable && svc enabled || return 1
    elif svc enabled;then return 1;fi
    if grep -qx running=1 "$1/state";then
        svc start || return 1
        for n in 1 2 3 4 5 6 7 8;do
            "$b" internal-ready && [ "$("$b" internal-process-count)" = 1 ] && return 0
            sleep 1
        done
        return 1
    fi
    stopped
}
finish_restore() {
    rc=$?
    trap - EXIT INT TERM HUP
    if [ "$dirty" = 1 ];then
        echo "回滚失败，恢复操作前版本" >&2
        apply "$work" || { echo "恢复失败，保留 $work" >&2;work=; }
    fi
    [ -z "$work" ] || rm -rf "$work"
    rmdir "$lock"
    exit "$rc"
}
trap finish_restore EXIT
trap 'exit 1' HUP TERM INT
exec 9>>"$root/tmp/liveguard-v01/operate.lock"
if command -v flock >/dev/null;then flock -n 9;fi
[ "$(pwd -P)" = "$(cd "$root/etc/.lg20.previous" && pwd -P)" ]
sha256sum -c sums
for f in "$i" "$b" "$c" bin init conf;do [ -f "$f" ] && [ ! -L "$f" ] || exit 1;done
[ "$(sha256sum < "$b"|cut -d' ' -f1)" = "$(sed -n 's/^target=//p' state)" ]
[ "$(sha256sum < "$i"|cut -d' ' -f1)" = "$(sed -n 's/^service=//p' state)" ]
grep -Fxq '# LiveGuard owned configuration' "$c"
work=$(mktemp -d "$root/tmp/lg.restore.XXXXXX")
cp -p "$b" "$work/bin"
cp -p "$i" "$work/init"
cp -p "$c" "$work/conf"
if svc enabled;then echo enabled=1;else echo enabled=0;fi > "$work/state"
if "$b" internal-ready;then echo running=1;else stopped && echo running=0 || exit 1;fi >> "$work/state"
dirty=1
apply . || exit 1
dirty=0
"$b" version
echo 回滚完成
rm -f bin init conf state owner sums restore
cd /
rmdir "$root/etc/.lg20.previous"
