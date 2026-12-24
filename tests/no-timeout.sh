#!/bin/sh
. "$(dirname "$0")/install-fixture.sh"
fixture "$work/install"
rm "$CONFIG"
mkdir -p "$FS/etc/rc.d" "$work/path"
# The command search path includes only fixture helpers and ordinary base tools.
for name in awk touch rmdir basename cat chmod cmp cp cut date dirname du echo env find grep head kill ln ls mkdir mktemp mv od printf ps pwd python3 readlink sed sh sha256sum sleep sort tail test tr uniq wc xargs cksum;do
    t=$(command -v "$name") || continue
    case "$t" in /*) ln -s "$t" "$work/path/$name";; esac
done
for tool in "$base"/tests/mocks/*;do
    case "$tool" in */timeout) continue;;esac
    ln -sf "$tool" "$work/path/"
done
# Mac lacks procfs. Substitute only the timer's Linux identity lookup.
if [ ! -r /proc/$$/stat ];then
    sed -e 's/FS= stat_start /timer_pid /g' -e '/^LG_TIMER=system/a\
timer_pid() { kill -0 "$1" 2>/dev/null && echo "$1"; }
' "$release_dir/install.sh" > "$work/input"
else
    cp "$release_dir/install.sh" "$work/input"
fi
make_installer "$work/input" "$work/installer"
export PATH="$work/path"
if command -v timeout;then exit 1;fi
/bin/dash "$work/installer" > "$work/result" 2>&1
grep '自检通过 internal' "$work/result"
grep '安装结果 成功' "$work/result"
"$FS/usr/sbin/liveguard" internal-ready
"$FS/usr/sbin/liveguard" uninstall
