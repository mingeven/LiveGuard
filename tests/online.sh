#!/bin/sh
. "$(dirname "$0")/install-fixture.sh"
fixture "$work/install"
rm "$CONFIG"
mkdir -p "$FS/etc/rc.d" "$work/net"
export PATH="$work/net:$PATH" LG_WEB="$work"
cat > "$work/net/curl" <<'END'
#!/bin/sh
echo "$*" >> "$LG_WEB/requests"
case "$*" in '-q -4 -fsSL --proto =https --proto-redir =https '*https://github.com/mingeven/LiveGuard/releases/*) ;;*)exit 77;;esac
while [ "$1" != -o ];do shift;done
case "$fault" in
    cut) echo broken > "$2";exit 18;;
    timeout) exit 28;;
    tls) exit 60;;
    short) echo bad > "$2";exit 0;;
    corrupt) sed '1s/sh/xx/' "$LG_WEB/install.sh" > "$2";exit 0;;
esac
cp "$LG_WEB/${3##*/}" "$2"
END
chmod +x "$work/net/curl"
make_installer "$release_dir/install.sh" "$work/install.sh"
pattern=$(echo "$release" | sed 's/[.]/[.]/g')
if [ -f releases/V2.0.1/install.sh ];then
    make_installer releases/V2.0.1/install.sh "$work/old"
else
    sed "s/$pattern/2.0.1/g" "$work/install.sh" > "$work/old"
fi
python3 -B - "$work" "$release" <<'PY'
from scripts.package import *
d=Path(sys.argv[1])
b=generate(d,sys.argv[2])
b.write_text(b.read_text().replace('/etc/openwrt_release',str(d/'install/etc/openwrt_release')).replace('/sbin/procd',str(d/'install/sbin/procd')).replace('/usr/sbin/liveguard',str(d/'install/usr/sbin/liveguard')).replace('/tmp/lg.',str(d/'lg.')))
PY
boot=$work/lg.sh
if [ -n "${LG_MEASURE-}" ];then echo "$work" > "$LG_MEASURE";fi
lg=$FS/usr/sbin/liveguard
ok(){ echo "PASS $1"; }
fail(){ if "$@" > "$work/result" 2>&1;then echo "unexpected success $*";exit 1;fi; }
export fault
for fault in cut timeout short corrupt tls;do
    : > "$work/requests"
    fail sh "$boot"
    [ ! -f "$lg" ]
    case "$fault" in
        timeout) [ "$(wc -l < "$work/requests")" -eq 2 ];ok I09;;
        cut) ok I08;;
        short) grep -q 校验失败 "$work/result";ok I10;;
        corrupt) grep -q 校验失败 "$work/result";ok I11;;
        tls) ok I12;;
    esac
done
fault=
echo 4096 > "$FS/tmp-free"
echo 1 > "$FS/free"
fail sh "$boot"
grep -q 持久存储 "$work/result"
rm "$FS/free"
ok I13
mkdir "$LIFECYCLE"
fail sh "$boot"
grep -q 安装锁 "$work/result"
rmdir "$LIFECYCLE"
ok I07
cp "$FS/uci" "$work/base"
: > "$FS/uci"
sh "$boot" > "$work/result"
"$lg" version
grep -q '安装结果 成功' "$work/result"
ok I01
ok I02
grep -q '^-q -4 ' "$work/requests"
ok I04
echo 'PENDING I03 real release'
sh "$boot" > "$work/result"
[ "$(wc -l < "$FS/service-operations")" -eq 1 ]
ok I06
[ "$("$lg" internal-process-count)" = 1 ] && [ -f "$FS/tmp/procd-enabled" ] || exit 1
ok I19
fail "$lg" rollback
"$lg" uninstall
cp "$work/base" "$FS/uci"
sh "$work/old" > "$work/result"
ok I18
sh "$boot" > "$work/result"
"$lg" version|grep "$release"
ok I05
wc -c "$FS"/etc/.lg20.previous/*
"$lg" rollback
"$lg" version|grep '2.0.1'
ok I17
sh "$boot" > "$work/result"
fail "$lg" diagnose
grep -q 心跳异常 "$work/result"
for cmd in status logs pause resume stop start restart;do "$lg" "$cmd" > "$work/result";echo "CLI $cmd";done
sed "s/$pattern/2.0.3/g" "$work/install.sh" > "$work/next"
mv "$work/next" "$work/install.sh"
python3 -B -c 'from scripts.package import *;generate(Path(sys.argv[1]),"2.0.3")' "$work"
fail "$lg" upgrade
"$lg" check 2.0.3
ok I16
export LG_FIXTURE_FAIL=once
fail "$lg" upgrade 2.0.3
grep -q '正在回滚' "$work/result"
"$lg" internal-ready
"$lg" version|grep "$release"
ok I15
unset LG_FIXTURE_FAIL
sed 's/ rc / stable /' "$work/version.txt" > "$work/stable"
mv "$work/stable" "$work/version.txt"
"$lg" check
"$lg" upgrade > "$work/result"
"$lg" version|grep '2.0.3'
ok I14
"$lg" rollback
"$lg" version|grep "$release"
"$lg" uninstall --keep
[ ! -e "$lg" ] && [ ! -e "$INIT" ] && [ ! -e "$STATE" ] && [ ! -e "$CONFIG" ] || exit 1
cmp "$FS/uci" "$work/base"
cmp "$FS"/etc/lg.saved.*/liveguard.conf src/liveguard.conf
ok I20
